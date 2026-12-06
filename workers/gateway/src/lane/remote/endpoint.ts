import {
  acquireInputDtoOf,
  acquireResultOf,
  bridgeCall,
  ENDPOINT_CLIENT_ADMITTED_HEADER,
  ENDPOINT_DECLINE_PACING_HEADER,
  ENDPOINT_DECLINE_REST_HEADER,
  ENDPOINT_MODE_HEADER,
  endpointReleaseInputDtoOf,
  endpointReleaseResultOf,
  endpointRootTarget,
  endpointTarget,
  fileRestAnswerOf,
  fileRestInputDtoOf,
  noteInputDtoOf,
  permitTokenDtoOf,
  retryReleaseInputDtoOf,
  retryReserveInputDtoOf,
  retryReserveResultOf,
  warmInputDtoOf,
  warmResultOf,
} from "@gray/lane-wire";
import {
  declineModeOf,
  type AcquireInput,
  type AcquireResult,
  type NoteInput,
  type PermitToken,
  type ReleaseInput,
  type ReleaseResult,
  type RestInput,
  type RetryReleaseInput,
  type RetryReserveInput,
  type RetryReserveResult,
  type WarmResult,
} from "@gray/endpoint";
import type { LocationHint } from "@gray/config/gateway";
import type { EndpointLocator, EndpointShardRpc } from "../../endpoints.ts";
import { BridgeCallError, BridgeClient, type BridgeClientOptions } from "./client.ts";

/**
 * True ONLY when an `endpoint.release` failure is a rolled-back or older bridge rejecting
 * `after_reset` as the sole unrecognized top-level key (`HTTP 400 bad_request` with
 * `unrecognizedKeys === ["after_reset"]`). Any other 400 or extra unrecognized key returns false.
 */
function isUnrecognizedAfterResetError(error: unknown): error is BridgeCallError {
  return (
    error instanceof BridgeCallError &&
    error.status === 400 &&
    (error.bridgeCode === "bad_request" || error.bridgeCode === null) &&
    error.unrecognizedKeys !== null &&
    error.unrecognizedKeys.length === 1 &&
    error.unrecognizedKeys[0] === "after_reset"
  );
}

/**
 * The endpoint shards over the bridge (design v2 section D, M16): the gateway's own
 * `EndpointLocator`/`EndpointShardRpc`, so `acquirePermit`, `releasePermit`, `notePermit` and the
 * retry concurrency in `endpoints.ts` are the main lane's code, unchanged.
 *
 * Every call is signed at the target `endpoint/region/index` (`@gray/lane-wire` `endpointTarget`),
 * the same name the gateway's locator uses. As with the account shards, every failure is a throw:
 * `acquirePermit` then treats the shard as unavailable, which is what a dead Durable Object already
 * means to it (`reason: "unanswered"`).
 *
 * `releaseRetry` and `probeAnswered` are bridge ops too (bridge-2). Both are best-effort in
 * `endpoints.ts` — each failure is swallowed there — so a lost call behaves as a lost DO call; but
 * forwarding them keeps the main lane's healing time (a retry place or gate pass is not left held
 * until its `until`).
 *
 * Since r16 (workers/lane-bridge IMPLEMENTATION_NOTES.md "Routing like the main gateway") the documents carry what the
 * main gateway's DO calls carry for its routing: the attempt's rank key (acquire, reserve_retry, the permit's key), its
 * measures (release, note), the rests its isolate ended and its snapshot's version (acquire); the answer the rests the
 * shard holds. Every bridge deployed since release Z12 takes them, so they are always sent.
 *
 * Since r17 a measure has a fifth member, whether the attempt was in its session (docs/utility-routing.md "The long
 * record"), and since r24 a buffered success's release carries its estimation point (`est`, two integers:
 * docs/utility-routing.md). Release Z18's bridge (main f95e9fa2f), the oldest an entry of this code meets or rolls back
 * to, takes both, so they are always sent, and a 400 throws as any other failure.
 */

export class RemoteEndpointShard extends BridgeClient implements EndpointShardRpc {
  readonly #identity: { readonly endpointId: string; readonly region: string; readonly index: number };

  constructor(options: BridgeClientOptions, endpointId: string, region: string, index: number) {
    super(options);
    this.#identity = { endpointId, region, index };
  }

  #target(): string {
    return endpointTarget(this.#identity);
  }

  async acquire(input: AcquireInput): Promise<AcquireResult> {
    const mode = declineModeOf(input.stream);
    const clientAdmitted = input.clientAdmitted === true;
    const result = acquireResultOf(
      await this.call("endpoint.acquire", bridgeCall("endpoint.acquire", this.#target()), acquireInputDtoOf(input), {
        headers: {
          [ENDPOINT_DECLINE_REST_HEADER]: "1",
          [ENDPOINT_MODE_HEADER]: mode,
          ...(clientAdmitted ? { [ENDPOINT_CLIENT_ADMITTED_HEADER]: "1" } : {}),
        },
      }),
    );
    return result.ok ? { ...result, permit: { ...result.permit, mode, ...(clientAdmitted ? { clientAdmitted: true } : {}) } } : result;
  }

  async release(input: ReleaseInput): Promise<ReleaseResult> {
    const pacing = input.outcome.kind === "not_counted" && input.outcome.reason === "relay_pacing_declined";
    const wireInput: ReleaseInput = pacing ? { ...input, outcome: { kind: "not_counted", reason: "relay_declined" } } : input;
    const mode = input.stream !== undefined ? declineModeOf(input.stream) : input.permit.mode;
    const clientAdmitted = input.clientAdmitted === true || input.permit.clientAdmitted === true;
    const headers: Record<string, string> = {
      ...(mode === undefined ? {} : { [ENDPOINT_MODE_HEADER]: mode }),
      ...(pacing ? { [ENDPOINT_DECLINE_PACING_HEADER]: "1" } : {}),
      ...(clientAdmitted ? { [ENDPOINT_CLIENT_ADMITTED_HEADER]: "1" } : {}),
    };
    const baseOptions = Object.keys(headers).length === 0 ? {} : { headers };
    const hasAfterReset = wireInput.afterReset === true;
    try {
      return endpointReleaseResultOf(
        await this.call(
          "endpoint.release",
          bridgeCall("endpoint.release", this.#target()),
          endpointReleaseInputDtoOf(wireInput),
          hasAfterReset ? { ...baseOptions, readUnrecognizedKeysOn400: true } : baseOptions,
        ),
      );
    } catch (error) {
      if (!hasAfterReset || !isUnrecognizedAfterResetError(error)) throw error;
      // Mixed-version rollback window: attempt 1 hit a newer bridge that emitted `x-gray-bridge-reset: 1`,
      // and attempt 2 landed on an older bridge whose strict schema rejects `after_reset`. Retry once
      // without `after_reset` so the release still reaches the shard instead of stranding the permit.
      const { afterReset: _dropped, ...downgraded } = wireInput;
      return endpointReleaseResultOf(
        await this.call(
          "endpoint.release",
          bridgeCall("endpoint.release", this.#target()),
          endpointReleaseInputDtoOf(downgraded),
          baseOptions,
        ),
      );
    }
  }

  async reserveRetry(input: RetryReserveInput): Promise<RetryReserveResult> {
    return retryReserveResultOf(
      await this.call("endpoint.reserve_retry", bridgeCall("endpoint.reserve_retry", this.#target()), retryReserveInputDtoOf(input), {
        headers: { [ENDPOINT_MODE_HEADER]: declineModeOf(input.stream) },
      }),
    );
  }

  async note(input: NoteInput): Promise<void> {
    const mode = input.stream !== undefined ? declineModeOf(input.stream) : input.permit.mode;
    const clientAdmitted = input.clientAdmitted === true || input.permit.clientAdmitted === true;
    const headers: Record<string, string> = {
      ...(mode === undefined ? {} : { [ENDPOINT_MODE_HEADER]: mode }),
      ...(clientAdmitted ? { [ENDPOINT_CLIENT_ADMITTED_HEADER]: "1" } : {}),
    };
    await this.call(
      "endpoint.note",
      bridgeCall("endpoint.note", this.#target()),
      noteInputDtoOf(input),
      Object.keys(headers).length === 0 ? {} : { headers },
    );
  }

  async releaseRetry(input: RetryReleaseInput): Promise<void> {
    await this.call("endpoint.release_retry", bridgeCall("endpoint.release_retry", endpointTarget(input)), retryReleaseInputDtoOf(input));
  }

  async probeAnswered(permit: PermitToken): Promise<void> {
    // The signed target is the permit's own shard: the same object the permit came from.
    await this.call("endpoint.probe_answered", bridgeCall("endpoint.probe_answered", permit.shard), permitTokenDtoOf(permit));
  }

  /**
   * The shard's standing grant before the route's first request (`endpoint.warm`, docs/request-path-availability.md M13):
   * the lane's warm-up (`warm.ts`), never the request path. A bridge of a release before the op answers an unknown path,
   * which throws here as every failure does. `timeoutMs`: the call's deadline (the warm's remaining time), in place of the
   * client's LANE_BRIDGE_CALL_MS.
   */
  async warm(timeoutMs?: number): Promise<WarmResult> {
    return warmResultOf(await this.call("endpoint.warm", bridgeCall("endpoint.warm", this.#target()), warmInputDtoOf(this.#identity), timeoutMs === undefined ? {} : { timeoutMs }));
  }

  /**
   * The bridge has no op for a probe going out (design v2 section D): a lane probe counts as sent from its result,
   * which says whether it went out (@gray/endpoint `probeResult`). Only a probe whose result never comes keeps no clock
   * for the next one's waiters.
   */
  async probeSent(_permit: PermitToken): Promise<void> {}
}

/** A fresh shard per name and region (`EndpointLocator`'s contract: a stub that broke is not reused). */
export function remoteEndpointLocator(options: BridgeClientOptions): EndpointLocator {
  return (name: string, _region: LocationHint) => {
    // The shard's name is `endpoint/region/index` (`@gray/endpoint` `shardName`); the bridge takes the
    // three parts so its target is the same Durable Object name the gateway would use.
    const parts = name.split("/");
    if (parts.length !== 3) throw new Error(`a lane endpoint shard name is endpoint/region/index, not ${name}`);
    const [endpointId, region, index] = parts as [string, string, string];
    const numeric = Number(index);
    if (!Number.isSafeInteger(numeric) || numeric < 0) throw new Error(`a lane endpoint shard index is a whole number, not ${index}`);
    return new RemoteEndpointShard(options, endpointId, region, numeric);
  };
}

/**
 * An endpoint root over the bridge (r16): the gateway's rests.ts `EndpointRootRests`, so `fileRest` is the main gateway's
 * code, one `endpoint.file_rest` call per root a rest covers, signed for the root's name (`endpointRootTarget`). The
 * rest goes without the upstream's words (`said`): they may quote the customer's request, and nothing of a request's
 * free text leaves the CVM (@gray/lane-wire allow.ts, M13). A failure throws as every failure does, and `fileRest`
 * takes it: no rest is filed there.
 */
export class RemoteEndpointRoot extends BridgeClient {
  readonly #capacityKey: string;

  constructor(options: BridgeClientOptions, capacityKey: string) {
    super(options);
    this.#capacityKey = capacityKey;
  }

  async rest(input: RestInput): Promise<{ readonly filed: boolean }> {
    const answer = await this.call("endpoint.file_rest", bridgeCall("endpoint.file_rest", endpointRootTarget(this.#capacityKey)), fileRestInputDtoOf({ ...input, rest: { ...input.rest, said: null } }));
    return fileRestAnswerOf(answer);
  }
}

/** A fresh root per capacity key (`EndpointRootLocator`'s contract). */
export function remoteEndpointRootLocator(options: BridgeClientOptions): (capacityKey: string) => RemoteEndpointRoot {
  return (capacityKey) => new RemoteEndpointRoot(options, capacityKey);
}
