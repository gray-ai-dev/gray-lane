import { emitStructuredLog } from "@gray/config/wide-log";
import {
  acquireInputDtoOf,
  acquireResultOf,
  bridgeCall,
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
  type BridgeResponseOf,
} from "@gray/lane-wire";
import {
  declineModeOf,
  healthNeutral,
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
import type { EndpointLocator, EndpointShardRpc } from "../../endpoint-rpc.ts";
import { BridgeCallError, BridgeClient, type BridgeClientOptions } from "./client.ts";

/**
 * The `endpoint.release` members a bridge of an earlier release may not know, each optional at the shard, which reads a
 * release without it as it always has: `after_reset` (only on the retry after a bridge reset), `tokens` (the
 * attempt's total for the provider quota count, B0), and `request_bytes` (the request body size for prompt-size TTFT buckets).
 */
const NEWER_RELEASE_MEMBERS = ["after_reset", "tokens", "request_bytes"] as const;

/** A health-exempt permit's mark in its release, as a bridge before it names it in a refusal (`releaseExempt`). */
const EXEMPT_MARK = "permit.health_exempt";

/** The release without the newer members a bridge refused; the others, which it took, stay. */
function withoutNewerMembers(input: ReleaseInput, refused: readonly string[]): ReleaseInput {
  const { afterReset, tokens, requestBytes, ...kept } = input;
  return {
    ...kept,
    ...(afterReset === undefined || refused.includes("after_reset") ? {} : { afterReset }),
    ...(tokens === undefined || refused.includes("tokens") ? {} : { tokens }),
    ...(requestBytes === undefined || refused.includes("request_bytes") ? {} : { requestBytes }),
  };
}

/**
 * The newer members an `endpoint.release` was refused for, when that is all it was refused for: `HTTP 400 bad_request`
 * (or a 400 without the code header, as from a bridge before it) whose one issue is unrecognized top-level keys
 * (a health-exempt permit's: whose every issue is unrecognized keys, read with their paths), each a newer member this
 * release sent (`sent`), none twice. The bridge's strict schema refuses the document before any shard
 * sees it, so a send without them is the release's first at the shard. Any other 400, an extra or unknown key, a key
 * this release did not send, a 5xx, a timeout or a lost connection answers null, and nothing is sent again here. So
 * does an ambiguous refusal, whose keys the client never reads (client.ts): a body or `detail` naming one member twice,
 * a code header present but malformed, or a 400 carrying a 5xx's flag in a header or in its body's `error`.
 */
function refusedNewerMembers<M extends string>(error: unknown, sent: readonly M[]): readonly M[] | null {
  if (!(error instanceof BridgeCallError) || error.status !== 400 || (error.bridgeCode !== "bad_request" && error.bridgeCode !== null)) return null;
  const keys = error.unrecognizedKeys;
  if (keys === null || keys.length === 0 || new Set(keys).size !== keys.length) return null;
  const refused = sent.filter((member) => keys.includes(member));
  return refused.length === keys.length ? refused : null;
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
 * docs/utility-routing.md). For the endpoint ops here, release Z18's bridge (main f95e9fa2f) takes both, so they are
 * always sent, and a 400 throws as any other failure. That bridge is no rollback target for the whole entry: it refuses
 * this entry's `records.index` rows (their attempts' `inSession` and r29 estimates, whose bridges deploy first).
 *
 * Since B0 a release carries the attempt's total tokens (`tokens`) for the provider quota count, apart from the
 * measure's output tokens. Bridges before B0 refuse it, so the bridge deploys first and the entry after; should an entry
 * meet such a bridge anyway (a bridge rolled back first), `release` sends once more without exactly the members that
 * bridge named (`refusedNewerMembers`), and the shard counts the measure's output tokens, as before B0.
 *
 * Each send, the first and the resend, is bounded by the bridge call's own deadline (`LANE_BRIDGE_CALL_MS`, 20 s), not
 * by `releasePermit`'s 10 s wait: that wait only stops the caller waiting. A release that waited for a connection or
 * whose refusal came after it still goes out, and a refusal of newer members alone still gets its one resend, so the
 * permit is handed back instead of held until its deadline. The shard counts each release once by its permit.
 */

export class RemoteEndpointShard extends BridgeClient implements Required<EndpointShardRpc> {
  readonly #identity: { readonly endpointId: string; readonly region: string; readonly index: number };

  constructor(options: BridgeClientOptions, endpointId: string, region: string, index: number) {
    super(options);
    this.#identity = { endpointId, region, index };
  }

  #target(): string {
    return endpointTarget(this.#identity);
  }

  /**
   * The acquire goes with `after_decline` when a relay declined the request (the early probe, @gray/endpoint
   * `AcquireInput.afterDecline`, 2026-12-13). A bridge before that member refuses it with a 400 naming it alone
   * (`refusedNewerMembers`); the acquire then goes once more without it, as before the member, so the shard refuses the
   * cooling key `breaker_open` and the request is answered as before. One warn line names the member, never a value.
   */
  async acquire(input: AcquireInput): Promise<AcquireResult> {
    return this.#acquire(input, false);
  }

  /**
   * A ModelTrace fingerprint probe's permit (EndpointShardCore `acquireExempt`): the acquire with `health_exempt`. A
   * bridge before that member refuses the document, and one whose shard lacks the call answers `object_unavailable`:
   * either throws, with nothing leased, and the route is passed over. It never goes again without the member, which would
   * make it an ordinary request at the shard.
   */
  async acquireExempt(input: AcquireInput): Promise<AcquireResult> {
    return this.#acquire(input, true);
  }

  async #acquire(input: AcquireInput, exempt: boolean): Promise<AcquireResult> {
    const mode = declineModeOf(input.stream);
    const options = { headers: { [ENDPOINT_DECLINE_REST_HEADER]: "1", [ENDPOINT_MODE_HEADER]: mode } };
    const document = acquireInputDtoOf(input, exempt);
    const sent = document.after_decline === undefined ? [] : (["after_decline"] as const);
    let answer: BridgeResponseOf<"endpoint.acquire">;
    try {
      answer = await this.call("endpoint.acquire", bridgeCall("endpoint.acquire", this.#target()), document, sent.length === 0 ? options : { ...options, readUnrecognizedKeysOn400: true });
    } catch (error) {
      const refused = refusedNewerMembers(error, sent);
      if (refused === null) throw error;
      emitStructuredLog({ level: "warn", event: "lane_endpoint_acquire_downgraded", unrecognized_keys: refused }, { stream: "warn" });
      const { afterDecline: _afterDecline, ...before } = input;
      answer = await this.call("endpoint.acquire", bridgeCall("endpoint.acquire", this.#target()), acquireInputDtoOf(before, exempt), options);
    }
    const result = acquireResultOf(answer);
    return result.ok ? { ...result, permit: { ...result.permit, mode } } : result;
  }

  async release(input: ReleaseInput): Promise<ReleaseResult> {
    const pacing = input.outcome.kind === "not_counted" && input.outcome.reason === "relay_pacing_declined";
    const wireInput: ReleaseInput = pacing ? { ...input, outcome: { kind: "not_counted", reason: "relay_declined" } } : input;
    const mode = input.stream !== undefined ? declineModeOf(input.stream) : input.permit.mode;
    const headers: Record<string, string> = {
      ...(mode === undefined ? {} : { [ENDPOINT_MODE_HEADER]: mode }),
      ...(pacing ? { [ENDPOINT_DECLINE_PACING_HEADER]: "1" } : {}),
    };
    const baseOptions = Object.keys(headers).length === 0 ? {} : { headers };
    const document = endpointReleaseInputDtoOf(wireInput);
    const sent = NEWER_RELEASE_MEMBERS.filter((member) => document[member] !== undefined);
    const reads = input.permit.healthExempt === true ? { readUnrecognizedMembersOn400: true } : sent.length === 0 ? {} : { readUnrecognizedKeysOn400: true };
    try {
      return endpointReleaseResultOf(await this.call("endpoint.release", bridgeCall("endpoint.release", this.#target()), document, { ...baseOptions, ...reads }));
    } catch (error) {
      const refused = refusedNewerMembers(error, sent);
      if (refused === null) throw error;
      // A mixed-version window: a bridge of an earlier release refused members it does not know. `after_reset`: attempt
      // 1 hit a newer bridge that said `x-gray-bridge-reset: 1` and attempt 2 landed on an older one. `tokens`: a bridge
      // before B0, whose shard then counts the measure's output tokens for the quota, as before B0. The release goes once
      // more without exactly those members, so it reaches the shard instead of stranding the permit; the other newer
      // member, when the bridge took it, stays. One warn line names the refused members, never a value.
      emitStructuredLog({ level: "warn", event: "lane_endpoint_release_downgraded", unrecognized_keys: refused }, { stream: "warn" });
      return endpointReleaseResultOf(await this.call("endpoint.release", bridgeCall("endpoint.release", this.#target()), endpointReleaseInputDtoOf(withoutNewerMembers(wireInput, refused)), baseOptions));
    }
  }

  /**
   * A health-exempt permit's release: `release`, whose token carries `health_exempt`, from which the bridge calls the
   * shard's `releaseExempt`. A bridge rolled back under the permit to one before that member refuses the document and
   * names it (`EXEMPT_MARK`), alone or with the newer members it does not know either. Only that refusal says the bridge is
   * older: any other 400 (this version's, when its read of the body broke off) is thrown, and `releasePermit` sends the
   * same release again.
   *
   * To the older bridge the release goes without the mark, first as a repeat: the shard that issued the permit still knows
   * what it was for and takes the outcome whole, and one that has restarted since ignores a repeat, so it never counts
   * the outcome for the route. What was not taken goes as a release that says nothing of the route's health, and what the
   * provider's quota watch reads of the outcome is lost there (`healthNeutral`). No line of the VM's says it, which would
   * be of these permits alone.
   */
  async releaseExempt(input: ReleaseInput): Promise<ReleaseResult> {
    try {
      return await this.release(input);
    } catch (error) {
      const refused = refusedNewerMembers(error, [
        EXEMPT_MARK,
        ...(input.afterReset === undefined ? [] : ["after_reset"]),
        ...(input.tokens === undefined ? [] : ["tokens"]),
        ...(input.requestBytes === undefined ? [] : ["request_bytes"]),
      ]);
      if (refused === null || !refused.includes(EXEMPT_MARK)) throw error;
      const older = withoutNewerMembers(input, refused);
      const { healthExempt: _healthExempt, ...permit } = older.permit;
      const { afterReset: _afterReset, ...rest } = older;
      const known = await this.release({ ...rest, permit, retry: true });
      return known.released ? known : this.release(healthNeutral(older));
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
    const headers: Record<string, string> = {
      ...(mode === undefined ? {} : { [ENDPOINT_MODE_HEADER]: mode }),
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
