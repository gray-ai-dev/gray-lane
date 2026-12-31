import { emitStructuredLog } from "@gray/config/wide-log";
import {
  accountRootTarget,
  accountTarget,
  admitInputDtoOf,
  admitResultOf,
  bridgeCall,
  countInputDtoOf,
  LANE_BRIDGE_READS_ADMIT_POOL_HEADER,
  type BilledPrefixMode,
  LANE_BRIDGE_BILLED_PREFIX_HEADER,
  LANE_BRIDGE_READS_HOLD_RAISE_HEADER,
  LANE_BRIDGE_READS_LIMIT_BUCKET_HEADER,
  LANE_ENTRY_READS_KEY_HELD_HEADER,
  LANE_ENTRY_READS_LIMIT_REASON_HEADER,
  LANE_ENTRY_READS_RUNNING_HEADER,
  countResultOf,
  keyRevokedInputDtoOf,
  keyRevokedResultOf,
  raiseInputDtoOf,
  raiseResultOf,
  releaseInputDtoOf,
  releaseResultOf,
  settleInputDtoOf,
  settleResultOf,
} from "@gray/lane-wire";
import { UNANSWERED_DISCONNECT_CLASSES } from "@gray/account";
import type { AdmitInput, AdmitResult, CountInput, CountResult, RaiseInput, RaiseResult, Region, ReleaseInput, ReleaseResult, SettleInput, SettleResult, ShardAddress, ShardLocator, ShardRaiseRpc, ShardRpc } from "@gray/account";
import { BridgeCallError, BridgeClient, type BridgeClientOptions } from "./client.ts";
import { hearNarrowing, mayNarrow, type NarrowingHeard } from "./narrowing-word.ts";

/**
 * Release detail keys added for CASE-05 per-key free-disconnect throttling. An older lane-bridge
 * whose strict `laneReleaseDetailSchema` predates them rejects `account.release` with HTTP 400
 * `bad_request` naming only a non-empty subset of these keys under `path: ["detail"]`.
 */
const DOWNGRADABLE_RELEASE_DETAIL_KEYS = new Set<string>(["bytes_delivered", "free_disconnect_class"]);

/** The classes a bridge of a release before 2026-12-22 refuses as a value of `free_disconnect_class`. */
const isUnansweredClass = (value: unknown): boolean => (UNANSWERED_DISCONNECT_CLASSES as readonly unknown[]).includes(value);

function isUnrecognizedReleaseDetailKeysError(error: unknown): error is BridgeCallError {
  return (
    error instanceof BridgeCallError &&
    error.status === 400 &&
    (error.bridgeCode === "bad_request" || error.bridgeCode === null) &&
    error.unrecognizedKeys !== null &&
    error.unrecognizedKeys.length > 0 &&
    error.unrecognizedKeys.every((key) => DOWNGRADABLE_RELEASE_DETAIL_KEYS.has(key))
  );
}

/** A 400 `bad_request` from the bridge (its code header says so, or a bridge before the header sends none): the document was refused before any shard was asked. */
function isPlainBadRequest(error: unknown): error is BridgeCallError {
  return error instanceof BridgeCallError && error.status === 400 && (error.bridgeCode === "bad_request" || error.bridgeCode === null);
}

/**
 * Which of an admit's newer members the bridge reads, as this process last heard it: its private pool (`private_pool_id`)
 * and its limit bucket (`bucket`). Each is on while the last bridge answer said so (lane-wire
 * `LANE_BRIDGE_READS_ADMIT_POOL_HEADER`, `LANE_BRIDGE_READS_LIMIT_BUCKET_HEADER`, which such a bridge sets on every answer),
 * off before any answer, after an answer without it, and after a refusal that named the member. One per process
 * (`LaneProcessState.bridgeReads`), fed by every answer of the request path's bridge clients (`entry.ts` `bridgeOptionsOf`:
 * the snapshot, the endpoints, the accounts), so any earlier request's reads have set it. The bridge's documents are strict:
 * a bridge of a build before a member refuses an admit that carries it (400), so the lane sends a member only to a bridge
 * that just said it reads it. In the moment a rollout or rollback mixes bridges, the one refusal it may still meet is read
 * off its unknown keys and the admit is sent again without them (`AccountShardRpc.admit`), as before those members.
 */
export class BridgeAdmitReads {
  #pool = false;
  #bucket = false;
  #narrowing: NarrowingHeard | null = null;
  #billedPrefix: BilledPrefixMode = "off";
  readonly #now: () => number;

  constructor(now: () => number = Date.now) {
    this.#now = now;
  }

  /** Whether the next admit may carry its pool. */
  get pool(): boolean {
    return this.#pool;
  }

  /** Whether the next admit may carry its bucket. */
  get bucket(): boolean {
    return this.#bucket;
  }

  /**
   * Whether the bridge serves `account.raise` and its operator turned narrowed holds on (`LANE_BRIDGE_READS_HOLD_RAISE_HEADER`).
   * Unlike the other members it does not go by the last answer alone (narrowing-word.ts).
   */
  get holdRaise(): boolean {
    return mayNarrow(this.#narrowing, this.#now());
  }

  /** How the bridge says to bound a prompt's input (`LANE_BRIDGE_BILLED_PREFIX_HEADER`): off unless it says `shadow` or `on`. */
  get billedPrefix(): BilledPrefixMode {
    return this.#billedPrefix;
  }

  /** A bridge answer's headers: each member on when they carry its header, off when they do not. */
  heard(headers: Headers): void {
    this.#pool = headers.get(LANE_BRIDGE_READS_ADMIT_POOL_HEADER) === "1";
    this.#bucket = headers.get(LANE_BRIDGE_READS_LIMIT_BUCKET_HEADER) === "1";
    // An answer without the pool header, which the bridge sets on every one of its own, is an error page from before the bridge.
    if (this.#pool) this.#narrowing = hearNarrowing(this.#narrowing, headers.get(LANE_BRIDGE_READS_HOLD_RAISE_HEADER) === "1", this.#now());
    const prefix = headers.get(LANE_BRIDGE_BILLED_PREFIX_HEADER);
    this.#billedPrefix = prefix === "on" || prefix === "shadow" ? prefix : "off";
  }

  /** A bridge refused `members`: off until an answer says otherwise. */
  refused(members: readonly NewerMember[]): void {
    if (members.includes("private_pool_id")) this.#pool = false;
    if (members.includes("bucket")) this.#bucket = false;
  }
}

/** The members of an admit that a bridge of a build before them refuses. */
const NEWER_MEMBERS = ["private_pool_id", "bucket"] as const;
type NewerMember = (typeof NEWER_MEMBERS)[number];

function isNewerMember(key: string): key is NewerMember {
  return (NEWER_MEMBERS as readonly string[]).includes(key);
}

/** The newer members `input` carries. */
function newerMembersOf(input: AdmitInput): NewerMember[] {
  return NEWER_MEMBERS.filter((member) => (member === "bucket" ? input.bucket !== undefined : input.privatePoolId !== undefined && input.privatePoolId !== null));
}

/** The admit without `members`: what a bridge that does not read them takes (a pool's admit and any other as before them). */
function without(input: AdmitInput, members: readonly NewerMember[]): AdmitInput {
  let out = input;
  if (members.includes("private_pool_id")) {
    const { privatePoolId: _pool, settlementMode: _mode, ...rest } = out;
    out = rest;
  }
  if (members.includes("bucket")) {
    const { bucket: _bucket, ...rest } = out;
    out = rest;
  }
  return out;
}

/** The members a 400 names, from a bridge whose strict admit schema predates them, when it names nothing else; or null. */
function unreadMembersOf(error: unknown): readonly NewerMember[] | null {
  if (!isPlainBadRequest(error) || error.unrecognizedKeys === null || error.unrecognizedKeys.length === 0) return null;
  return error.unrecognizedKeys.every(isNewerMember) ? (error.unrecognizedKeys as readonly NewerMember[]) : null;
}

/**
 * The account shards over the bridge (design v2 section D, M16): an implementation of the gateway's
 * own `ShardLocator`/`ShardRpc`, so `admitWithRetry`, `settleWithRetry` and the in-doubt handling
 * in `inference.ts` are the main lane's code, unchanged.
 *
 * Each call is one signed `account.admit|count|raise|settle|release` at the target `workspace/region/index`
 * (`@gray/lane-wire` `accountTarget`), the same name the gateway's own locator uses.
 *
 * Every failure is a throw (see `client.ts`): a shard the bridge could not reach must look to the
 * caller like a Durable Object that did not answer, never like a refusal. "settle answers 503 after
 * the shard committed" is therefore a thrown error and the gateway's in-doubt path; a `release`
 * that timed out after the shard released is a thrown error too and the hold is released again on
 * the next retry (a well-formed `released: false` with `prior` is a result, not an error).
 *
 * An admit or a count tells the shard how long the gateway waits for it (`waitMs`, so the shard issues no hold after the
 * gateway moved on and answers `unavailable` while there is still time to read it). Over the bridge the way back is longer
 * than a Durable Object call's: the lane sends the wait less LANE_BRIDGE_ANSWER_MARGIN_MS, and the bridge takes off its own
 * time before it calls the shard (docs/request-path-availability.md M14). Staging 2026-10-30: told the whole 1.5 s an
 * attempt waits, a shard that got the call 1 s late admitted 40 ms after the lane gave up, and the lane's next attempt went to
 * another cold shard instead of back to it.
 */
export class AccountShardRpc extends BridgeClient implements ShardRpc, ShardRaiseRpc {
  readonly #address: ShardAddress;
  readonly #answerMarginMs: number;
  readonly #reads: BridgeAdmitReads;

  /**
   * `reads`: the process's (`LaneProcessState.bridgeReads`), which every answer of the request path's bridge clients
   * updates (`bridgeOptionsOf`); this client's own answers update it too, so a client made without that wiring still learns.
   */
  constructor(options: BridgeClientOptions, address: ShardAddress, answerMarginMs = 0, reads: BridgeAdmitReads = new BridgeAdmitReads()) {
    super({
      ...options,
      onHeaders: (headers) => {
        options.onHeaders?.(headers);
        reads.heard(headers);
      },
    });
    this.#address = address;
    this.#answerMarginMs = answerMarginMs;
    this.#reads = reads;
  }

  /**
   * An admit carries its pool and its limit bucket only while the bridge said it reads them (`BridgeAdmitReads`);
   * otherwise it goes as before the member, and the shard draws no commitment for it, or counts it in the workspace's
   * total alone. A refusal that names those members alone (a bridge of a build before, met in the moment of a rollout or
   * rollback) is sent again without them, once, as `release` does with its newer detail keys: the bridge refused the
   * document before it called the shard, so no hold was made.
   *
   * Every admit says this entry reads a `key_limit` refusal's `held`, a `key_rate_limit` refusal's `limit_reason` and a
   * `duplicate` refusal's `running` (lane-wire `LANE_ENTRY_READS_KEY_HELD_HEADER`, `LANE_ENTRY_READS_LIMIT_REASON_HEADER`,
   * `LANE_ENTRY_READS_RUNNING_HEADER`), the entry's own values on the request it builds; a bridge of a build before them ignores the headers.
   */
  async admit(input: AdmitInput): Promise<AdmitResult> {
    const target = accountTarget(this.#address);
    const send = without(input, newerMembersOf(input).filter((member) => (member === "bucket" ? !this.#reads.bucket : !this.#reads.pool)));
    const headers = { [LANE_ENTRY_READS_KEY_HELD_HEADER]: "1", [LANE_ENTRY_READS_LIMIT_REASON_HEADER]: "1", [LANE_ENTRY_READS_RUNNING_HEADER]: "1" };
    const call = (document: AdmitInput, readUnrecognized: boolean) =>
      this.call("account.admit", bridgeCall("account.admit", target), admitInputDtoOf({ ...document, waitMs: this.#wait(document.waitMs) }), readUnrecognized ? { headers, readUnrecognizedKeysOn400: true } : { headers });
    if (newerMembersOf(send).length === 0) return admitResultOf(await call(send, false));
    try {
      return admitResultOf(await call(send, true));
    } catch (error) {
      const refused = unreadMembersOf(error);
      if (refused === null) throw error;
      this.#reads.refused(refused);
      const event = refused.includes("private_pool_id") ? "lane_account_admit_pool_downgraded" : "lane_account_admit_bucket_downgraded";
      emitStructuredLog({ level: "warn", event, unrecognized_keys: refused }, { stream: "warn" });
      return admitResultOf(await call(without(send, refused), false));
    }
  }

  /** A keyed request no admission counted, against its key's requests per minute (key-rate.ts). */
  async count(input: CountInput): Promise<CountResult> {
    const target = accountTarget(this.#address);
    return countResultOf(await this.call("account.count", bridgeCall("account.count", target), countInputDtoOf({ ...input, waitMs: this.#wait(input.waitMs) })));
  }

  /** A larger bound for an open hold. Each call is signed anew, so a repeat has a nonce of its own (@gray/account `raiseWithRetry`). */
  async raise(input: RaiseInput): Promise<RaiseResult> {
    const target = accountTarget(this.#address);
    return raiseResultOf(await this.call("account.raise", bridgeCall("account.raise", target), raiseInputDtoOf({ ...input, waitMs: this.#wait(input.waitMs) })));
  }

  /** What the shard is told of the gateway's `waitMs`: the margin for the way back kept, at least 1 ms (the wire's least). */
  #wait(waitMs: number): number {
    return Math.max(1, waitMs - this.#answerMarginMs);
  }

  async settle(input: SettleInput): Promise<SettleResult> {
    const target = accountTarget(this.#address);
    const dto = settleInputDtoOf(input);
    try {
      return settleResultOf(await this.call("account.settle", bridgeCall("account.settle", target), dto));
    } catch (error) {
      if (!(dto.meta?.hold_mode === "expected" && isPlainBadRequest(error))) throw error;
      // Rollback safety (debt mode's lane path, 2026-12-14): a lane-bridge of a release before it reads only `worst_case`
      // there and refuses the settle with 400 before any shard is asked. The settlement itself does not depend on the
      // member (the hold's token says what was held), so it is sent once more without it, and the ledger row has no hold
      // mode rather than a wrong one. Another 400 throws as before.
      emitStructuredLog({ level: "warn", event: "lane_account_settle_hold_mode_downgraded" }, { stream: "warn" });
      const { hold_mode: _mode, ...meta } = dto.meta!;
      return settleResultOf(await this.call("account.settle", bridgeCall("account.settle", target), { ...dto, meta }));
    }
  }

  async release(input: ReleaseInput): Promise<ReleaseResult> {
    const target = accountTarget(this.#address);
    const dto = releaseInputDtoOf(input);
    const hasNewDetailFields =
      dto.detail !== null &&
      (Object.hasOwn(dto.detail, "bytes_delivered") || Object.hasOwn(dto.detail, "free_disconnect_class"));
    try {
      return releaseResultOf(
        await this.call(
          "account.release",
          bridgeCall("account.release", target),
          dto,
          hasNewDetailFields ? { readUnrecognizedKeysOn400: ["detail"] } : {},
        ),
      );
    } catch (error) {
      const { bytes_delivered: delivered, free_disconnect_class: cls, ...rest } = dto.detail ?? {};
      const unknownKeys = hasNewDetailFields && isUnrecognizedReleaseDetailKeysError(error) ? error.unrecognizedKeys : null;
      const classRefused = unknownKeys === null && isUnansweredClass(cls) && isPlainBadRequest(error);
      if (unknownKeys === null && !classRefused) throw error;
      // Mixed-version / rollback safety (CASE-05 R1): an older lane-bridge refuses the release with 400 before any shard is
      // asked, for keys its strict detail schema predates (`bytes_delivered`, `free_disconnect_class`) or for a class it
      // does not know. Strip only what it refused, warn, and retry once so the customer's hold never sticks open.
      emitStructuredLog({
          level: "warn",
          event: classRefused ? "lane_account_release_class_downgraded" : "lane_account_release_detail_downgraded",
          ...(classRefused ? {} : { unrecognized_keys: unknownKeys }),
        }, { stream: "warn" });
      const kept = classRefused && delivered !== undefined ? { ...rest, bytes_delivered: delivered } : rest;
      const downgraded = {
        ...dto,
        detail: Object.keys(kept).length === 0 ? null : kept,
      };
      return releaseResultOf(await this.call("account.release", bridgeCall("account.release", target), downgraded));
    }
  }
}

/**
 * A fresh `ShardRpc` per address, as `ShardLocator` promises: a stub that broke must not be reused.
 * The bridge call is stateless, so "fresh" here means a new object (and a new nonce per call).
 */
export function remoteShardLocator(options: BridgeClientOptions, answerMarginMs = 0, reads: BridgeAdmitReads = new BridgeAdmitReads()): ShardLocator {
  return (address: ShardAddress) => new AccountShardRpc(options, address, answerMarginMs, reads);
}

/**
 * How the entry narrows and raises holds (inference/hold-cover.ts `HoldRaiser`): on while the bridge's answers say so
 * (narrowing-word.ts), and off before any. A hold narrowed while it was on is raised whatever later answers say.
 */
export function remoteHoldRaiser(options: BridgeClientOptions, answerMarginMs: number, reads: BridgeAdmitReads): { readonly on: () => boolean; readonly locate: (address: ShardAddress) => ShardRaiseRpc } {
  return { on: () => reads.holdRaise, locate: (address) => new AccountShardRpc(options, address, answerMarginMs, reads) };
}

/**
 * A workspace's account root over the bridge (`account.keyRevoked`, GL-20): read-only revocation
 * check while the snapshot is stale (`checkStaleKey`). Every failure throws (fail-closed), so an
 * un-upgraded or unreachable bridge produces 503 `auth_snapshot_expired`
 * with `Retry-After: 2` only when the snapshot is stale and a key was presented.
 */
export class AccountRootClient extends BridgeClient {
  constructor(options: BridgeClientOptions) {
    super(options);
  }

  async keyRevoked(workspace: string, home: Region, keyId: string): Promise<boolean> {
    const target = accountRootTarget(workspace);
    const result = keyRevokedResultOf(
      await this.call("account.keyRevoked", bridgeCall("account.keyRevoked", target), keyRevokedInputDtoOf({ workspace, home, keyId })),
    );
    return result.revoked;
  }
}

/** Remote `KeyRevocationCheck` over the lane bridge, failing closed on any bridge or root error. */
export function remoteKeyRevoked(options: BridgeClientOptions): (workspace: string, home: Region, keyId: string) => Promise<boolean> {
  const client = new AccountRootClient(options);
  return (workspace, home, keyId) => client.keyRevoked(workspace, home, keyId);
}
