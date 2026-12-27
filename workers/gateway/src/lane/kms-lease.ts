import { parsePlain } from "@gray/json";
import { KMS_LEASE_ERROR_MAX, KMS_LEASE_OUTCOMES, KMS_LEASE_REASON_MAX, KMS_LEASE_REASON_PATTERN, type StackReportKmsLease } from "@gray/lane-wire";
import { RelayConnectorError, type Credential, type StackSealedAccount } from "@gray/relay-connector";
import { z } from "zod";
import type { StackRelayConfigProvider } from "./stack-config.ts";
import type { LaneCredentialSource } from "./types.ts";

/**
 * The KMS lease's gate in the lane Worker (docs/design/relay-no-always-on-host.md H9, section 13.11 P2c-2).
 *
 * A relay stack VM on an on-chain KMS keeps a lease: the supervisor (deploy/tee/bin/entrypoint.mjs) asks the KMS for the
 * app key again every 10 minutes (deploy/tee/bin/kms-lease.mjs) and pushes each change of the lease to this Worker, a
 * `PUT /v1/lane/kms-lease` on a unix socket of the lane container's own tmpfs bound to the `kmsLease` entrypoint
 * (`kmsLeasePushSchema`; at once on a change, and again every 15 s). The deployment says a lease applies with the
 * `LANE_KMS_LEASE` binding, which the entrypoint renders only when the measured compose names the KMS (LANE_KMS_URL).
 *
 * **The rule.** Without a lease (a phase-1 app) the gate always serves. With one, the relay's accounts are served at
 * `now` only when the last pushed state serves and `now` is before its lease end: a refusal stops them at the push that
 * carries it; a lease that ran out stops them at its end even if no push comes (the supervisor pushes then too, and
 * every credential exit checks the clock). Before the first push the gate does not serve: nothing says the KMS allowed
 * this boot. A Worker that stops hearing from the supervisor therefore keeps the last state it was told until that
 * state's lease end, and not a moment longer.
 *
 * **What it gates.** Every way a sealed credential leaves the store for use (`gatedCredentials`): the account set the
 * stack services read (`stackAccounts`: the relay's config document and `/credentials`, egress's request table, the
 * own-call accounts egress keeps up and the account tests), the request path's `upstreamAuth`, and the relay config a
 * request is planned on (`gatedStackConfig`: no config, so no rid at egress and no vendor call, from the moment the
 * lease stops serving, before egress's table is pushed empty behind it). Gated, the store
 * keeps what it holds (its bundle expiry included, which phase 1 needs), so serving again brings the accounts back
 * without a restart or a new delivery. The intake still accepts sealed credentials, and the report says why nothing is
 * served (`kms_lease`).
 */

/** The supervisor's route on the lease socket (kms-lease.mjs `KMS_LEASE_WORKER_PATH`). */
export const KMS_LEASE_PATH = "/v1/lane/kms-lease";
/** The binding the entrypoint renders for a lease app, and its one value. */
export const KMS_LEASE_BINDING = "LANE_KMS_LEASE";
export const KMS_LEASE_REQUIRED = "required";
/**
 * The headers egress takes the lease bound in, with every account table and own-call set (deploy/tee/egress
 * stack_lease.go): `LEASE_UNTIL_HEADER` carries Unix milliseconds (0 while the lease does not serve) for rolling-deploy
 * compatibility, and `LEASE_TTL_HEADER` carries remaining milliseconds strictly bounded to `<= push.lease_ttl_ms`
 * (0 while not serving, expired, or after a backward clock reading) so egress anchors a monotonic Go `time.Now().Add(ttl)`
 * deadline that a wall-clock step inside workerd can never inflate.
 */
export const LEASE_UNTIL_HEADER = "x-gray-lease-until";
export const LEASE_TTL_HEADER = "x-gray-lease-ttl-ms";
/** A push is a few hundred bytes; anything larger is refused before it is parsed. */
export const KMS_LEASE_PUSH_MAX_BYTES = 4096;

const msTime = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
// workerd exposes only a wall-based clock (verified on workerd 2026-10-06: performance.timeOrigin === 0 and
// performance.now() === Date.now()). KmsLeaseGate therefore does NOT rely on workerd for monotonicity: the supervisor
// (Node process.hrtime.bigint()) is the monotonic authority, and this gate fails closed immediately if now() ever
// regresses below a previously observed reading while capping forwarded TTL strictly to <= push.lease_ttl_ms.
const defaultWallNow = (): number => Date.now();

/** The supervisor's push (kms-lease.mjs `kmsLeaseWire`): wall-clock fields plus optional monotonic remaining TTL (`lease_ttl_ms`) and unreachable `last_error`. */
export const kmsLeasePushSchema = z
  .object({
    serving: z.boolean(),
    lease_until_ms: msTime,
    lease_ttl_ms: msTime.optional(),
    last_check_ms: msTime.nullable(),
    last_outcome: z.enum(KMS_LEASE_OUTCOMES).nullable(),
    refused_reason: z.string().min(1).max(KMS_LEASE_REASON_MAX).regex(KMS_LEASE_REASON_PATTERN).nullable(),
    last_error: z.string().min(1).max(KMS_LEASE_ERROR_MAX).regex(KMS_LEASE_REASON_PATTERN).nullable().optional(),
  })
  .strict()
  .refine((p) => p.last_error === undefined || p.last_error === null || p.last_outcome === "unreachable", {
    message: "last_error applies only when last_outcome is unreachable",
    path: ["last_error"],
  });
export type KmsLeasePush = z.infer<typeof kmsLeasePushSchema>;

/** Both lease headers forwarded to egress, sampled from one clock reading, plus a stable dedup key. */
export interface EgressLeaseBound {
  readonly until: number;
  readonly ttlMs: number;
  readonly key: string;
}

/** A push's text read as its state, or null when it is not one. */
export function kmsLeasePushOf(text: string): KmsLeasePush | null {
  let value: unknown;
  try {
    value = parsePlain(text);
  } catch {
    return null;
  }
  const parsed = kmsLeasePushSchema.safeParse(value);
  return parsed.success ? parsed.data : null;
}

/**
 * In-isolate gate for the supervisor's KMS lease.
 *
 * Because workerd's `Date.now()` and `performance.now()` share the same wall clock (not monotonic), this gate models
 * explicit fail-closed state rather than pretending workerd has a monotonic clock:
 * - Every push re-anchors from `push.lease_ttl_ms` (from the supervisor's Node `hrtime` clock), falling back to
 *   `Math.max(0, push.lease_until_ms - nowMs)` only for legacy pre-TTL pushes.
 * - Whenever `serving(now)` or `remainingTtlMs(now)` observes `now < lastObservedNow` (backward wall-clock step), the
 *   gate immediately latches expired (`serving = false`, `ttl = 0`) instead of freezing or extending time.
 * - `remainingTtlMs(now)` is strictly bounded to `[0, pushTtlMs]`, so forwarded `X-Gray-Lease-TTL-Ms` can never
 *   inflate Go egress's monotonic deadline.
 */
export class KmsLeaseGate {
  readonly #now: () => number;
  #state: KmsLeasePush | null = null;
  #receivedAt: number | null = null;
  #anchorNow: number | null = null;
  #pushTtlMs = 0;
  #lastObservedNow: number | null = null;
  #clockRegressed = false;
  #lastServing = false;
  #revision = 0;

  constructor(now: () => number = defaultWallNow) {
    this.#now = now;
  }

  /** The state last pushed, or null before the first push. */
  get state(): KmsLeasePush | null {
    return this.#state;
  }

  /** When the last push arrived, or null. */
  get receivedAt(): number | null {
    return this.#receivedAt;
  }

  #observe(nowMs: number): void {
    if (this.#lastObservedNow !== null && nowMs < this.#lastObservedNow) {
      this.#clockRegressed = true;
    } else if (this.#lastObservedNow === null || nowMs > this.#lastObservedNow) {
      this.#lastObservedNow = nowMs;
    }
  }

  /**
   * Take a push. True when what the gate answers may have changed (serving, an expiry or backward-clock transition,
   * the lease end, the outcome, the reason, or a TTL renewal): the caller then rebuilds what it serves and pushes
   * egress's account sets at once.
   */
  update(push: KmsLeasePush, nowMs = this.#now()): boolean {
    const previous = this.#state;
    const prevNotifiedServing = this.#lastServing;
    const prevPushTtlMs = this.#pushTtlMs;
    const wasServing = this.serving(nowMs);
    const regressedBeforePush = this.#clockRegressed;

    let pushTtlMs: number;
    if (!push.serving || push.refused_reason !== null) {
      pushTtlMs = 0;
    } else if (push.lease_ttl_ms !== undefined) {
      // Authoritative remaining TTL from the supervisor's monotonic hrtime clock: re-anchor cleanly at nowMs.
      pushTtlMs = push.lease_ttl_ms;
    } else if (regressedBeforePush) {
      // Legacy push without lease_ttl_ms after a backward wall-clock step: fail closed rather than computing an
      // inflated (lease_until_ms - nowMs) TTL from the regressed wall clock.
      pushTtlMs = 0;
    } else {
      pushTtlMs = Math.max(0, push.lease_until_ms - nowMs);
    }

    this.#state = push;
    this.#receivedAt = nowMs;
    this.#anchorNow = nowMs;
    this.#pushTtlMs = pushTtlMs;
    if (push.lease_ttl_ms !== undefined || !regressedBeforePush) {
      // Fresh authoritative TTL push (or normal forward legacy push) re-anchors the observation high-water mark.
      this.#lastObservedNow = nowMs;
      this.#clockRegressed = false;
    }

    const isServingNow = this.serving(nowMs);
    this.#lastServing = isServingNow;
    const changed =
      previous === null ||
      wasServing !== isServingNow ||
      prevNotifiedServing !== isServingNow ||
      previous.serving !== push.serving ||
      previous.lease_until_ms !== push.lease_until_ms ||
      previous.last_outcome !== push.last_outcome ||
      previous.refused_reason !== push.refused_reason ||
      (previous.last_error ?? null) !== (push.last_error ?? null) ||
      (isServingNow && pushTtlMs > prevPushTtlMs);
    if (changed) this.#revision += 1;
    return changed;
  }

  /**
   * Remaining milliseconds until the anchored TTL elapses at `nowMs`, strictly bounded to `[0, pushTtlMs]`.
   * Returns 0 when not serving, expired, or if `nowMs` has regressed below a previously observed clock reading.
   */
  remainingTtlMs(nowMs = this.#now()): number {
    this.#observe(nowMs);
    const state = this.#state;
    if (
      state === null ||
      !state.serving ||
      state.refused_reason !== null ||
      this.#clockRegressed ||
      this.#anchorNow === null ||
      this.#pushTtlMs <= 0
    ) {
      return 0;
    }
    const elapsed = nowMs - this.#anchorNow;
    if (elapsed < 0) {
      this.#clockRegressed = true;
      return 0;
    }
    return Math.max(0, Math.min(this.#pushTtlMs, Math.round(this.#pushTtlMs - elapsed)));
  }

  /** Whether the relay's accounts may be used at `nowMs` (fail-closed on refusal, expiry, or backward clock step). */
  serving(nowMs = this.#now()): boolean {
    this.#observe(nowMs);
    const state = this.#state;
    if (
      state === null ||
      !state.serving ||
      state.refused_reason !== null ||
      this.#clockRegressed ||
      this.#anchorNow === null ||
      this.#pushTtlMs <= 0
    ) {
      return false;
    }
    const elapsed = nowMs - this.#anchorNow;
    if (elapsed < 0) {
      this.#clockRegressed = true;
      return false;
    }
    return elapsed < this.#pushTtlMs;
  }

  /**
   * The lease's end egress holds the relay's accounts to (`LEASE_UNTIL_HEADER`): the pushed end while the lease serves
   * at `nowMs`, else 0 (already past).
   */
  servesUntil(nowMs = this.#now()): number {
    const state = this.#state;
    return state !== null && this.serving(nowMs) ? state.lease_until_ms : 0;
  }

  /** Both lease headers for egress (`LEASE_UNTIL_HEADER` + `LEASE_TTL_HEADER`), sampled from one clock reading. */
  egressBound(nowMs = this.#now()): EgressLeaseBound {
    const state = this.#state;
    const ttlMs = this.remainingTtlMs(nowMs);
    if (state === null || ttlMs <= 0) {
      return { until: 0, ttlMs: 0, key: `${this.#revision}:0` };
    }
    return { until: state.lease_until_ms, ttlMs, key: `${this.#revision}:1` };
  }

  /** The report's `kms_lease` (S42, P2c-2): seconds, closed words, the refusal reason or unreachable error as the supervisor cut it. */
  report(nowMs = this.#now()): StackReportKmsLease {
    const state = this.#state;
    if (state === null) return { serving: false, lease_until_s: null, last_check_s: null, last_outcome: null, refused_reason: null };
    const lastOutcome = state.last_check_ms === null ? null : state.last_outcome;
    return {
      serving: this.serving(nowMs),
      lease_until_s: Math.floor(state.lease_until_ms / 1000),
      last_check_s: state.last_check_ms === null || state.last_outcome === null ? null : Math.floor(state.last_check_ms / 1000),
      last_outcome: lastOutcome,
      refused_reason: state.refused_reason,
      ...(lastOutcome === "unreachable" && state.last_error !== undefined && state.last_error !== null ? { last_error: state.last_error } : {}),
    };
  }
}

/** What the stack services read of the credential store. */
export interface StackCredentialStore {
  stackAccounts(relayId: string, nowMs: number): readonly StackSealedAccount[];
  applyRefreshed(relayId: string, accountId: string, basedOn: bigint, credential: Credential): boolean;
  stackLease(relayId: string): bigint | null;
}

/**
 * The store as the stack services see it behind the gate: no account while the lease does not serve. A token egress
 * refreshed is still taken (`applyRefreshed`: it stays in the store, unused, and serves again with the account), and
 * `stackLease` is the bundle's own end, unchanged (the report's `boot.lease_expires_at_s`).
 */
export function gatedStackCredentials<T extends StackCredentialStore>(store: T, gate: KmsLeaseGate | null): StackCredentialStore {
  if (gate === null) return store;
  return {
    // Sample the gate's own live clock (never a caller's pre-await nowMs, which can legitimately be older than a
    // concurrent lease push or later live clock reading and would falsely trip backward-clock detection).
    stackAccounts: (relayId, nowMs) => (gate.serving() ? store.stackAccounts(relayId, nowMs) : []),
    applyRefreshed: (relayId, accountId, basedOn, credential) => store.applyRefreshed(relayId, accountId, basedOn, credential),
    stackLease: (relayId) => store.stackLease(relayId),
  };
}

/**
 * The request path's credential source behind the gate: while the lease does not serve, an account's auth headers are
 * refused as the store refuses an expired bundle's (`bundle_expired`), so the request moves on as it does then.
 */
export function gatedUpstreamAuth(store: LaneCredentialSource, gate: KmsLeaseGate | null): LaneCredentialSource {
  if (gate === null) return store;
  return {
    upstreamAuth: (accountId, nowMs, relayId) => {
      if (!gate.serving()) throw new RelayConnectorError("bundle_expired");
      return store.upstreamAuth(accountId, nowMs, relayId);
    },
  };
}

/**
 * The relay config the request path plans on (`StackRelayConfigProvider.current`), behind the gate: null while the lease
 * does not serve, so a request (the entry's peer hop or a direct one) is `config_unready` and dials nothing. Checked on
 * every request, on the gate's live clock: a refusal, expiry, or backward clock step stops new vendor calls at once,
 * whatever the refresh that empties egress's table is still waiting for (the bridge). The service's own refresh still runs.
 */
export function gatedStackConfig(provider: StackRelayConfigProvider, gate: KmsLeaseGate | null, _now?: () => number): StackRelayConfigProvider {
  if (gate === null) return provider;
  const violation = provider.violation;
  const passedOver = provider.passedOver;
  return {
    // Both are the boot's, fixed (the measured relay id and image).
    relayId: provider.relayId,
    relayImage: provider.relayImage ?? null,
    current: (ctx) => {
      const config = provider.current(ctx);
      return gate.serving() ? config : null;
    },
    ...(violation === undefined ? {} : { violation: (found, requestId, ctx) => violation.call(provider, found, requestId, ctx) }),
    ...(passedOver === undefined ? {} : { passedOver: (accountIds) => passedOver.call(provider, accountIds) }),
  };
}
