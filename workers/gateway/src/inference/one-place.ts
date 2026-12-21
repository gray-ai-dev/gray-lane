/**
 * One place at a time on its route for a ModelTrace fingerprint probe (2026-12-19): the probe asks for its next place, a
 * repeat's after an attempt that failed included, only once the last one is known to be back. The console's round then has
 * no more than one of its requests at the route, and knows that a probe Gray ended asks for no place any more. Only a
 * probe whose verified ticket says it is one (`run.caller.fingerprintCheck`) gets its shards this way (intake.ts
 * `takeModelCheck`); every other request, the console's other checks too, repeats as before.
 */
import { rpcMethodMissing } from "@gray/config/gateway";
import type { AcquireResult, PermitToken, ReleaseInput, ReleaseResult } from "@gray/endpoint";
import { lacksCall, type EndpointLocator, type EndpointShardRpc } from "../endpoint-rpc.ts";

/** The last place asked for. */
interface Place {
  /** Null while its shard has not answered, and for good when the call for it failed: it may have been given. */
  permit: PermitToken | null;
  /** Its way back, once it was given back: ends when its shard answered, or did not. */
  back: Promise<void> | null;
  /** Until its shard says it is back. */
  out: boolean;
}

const samePermit = (a: PermitToken, b: PermitToken): boolean => a.shard === b.shard && a.epoch === b.epoch && a.id === b.id && a.incarnation === b.incarnation;

/**
 * `inner`'s shards for one request that holds one place at a time, at whichever shard. A place given back counts as free
 * once its shard says so, and not when its upstream may still be working on it. While one is out, a permit or a repeat's
 * ticket is refused here at once, as a full route refuses it, and nothing is asked of a shard. A repeat waits for the last
 * place before it asks (`lastBack`; dispatch-env.ts `retryTicket`), while it may still be sent: waited for here, the ask
 * would go to the shard after the request that made it had given up.
 *
 * A health-exempt fingerprint probe asks by `acquireExempt` and returns by `releaseExempt` (never falling back to
 * `acquire`), sharing the same single-place guard with `acquire`/`release` (including a `healthNeutral` fallback release
 * against a shard of a release before `releaseExempt`). A shard that lacks `acquireExempt` (`rpcMethodMissing`) granted no
 * permit, so `out` clears before rethrowing; any other failure leaves `out` held because the shard's answer was lost.
 */
export function onePlace(inner: EndpointLocator): { readonly endpoints: EndpointLocator; readonly lastBack: () => Promise<void> } {
  let last: Place | null = null;
  const take = async (ask: () => Promise<AcquireResult>, exempt: boolean): Promise<AcquireResult> => {
    if (last?.out === true) return { ok: false, reason: "busy", retryAfterMs: null, leasePending: false, viewVersion: 0, shardsPerRegion: 0 };
    const place: Place = (last = { permit: null, back: null, out: true });
    let answer: AcquireResult;
    try {
      answer = await ask();
    } catch (error) {
      if (exempt && rpcMethodMissing(error, "acquireExempt")) place.out = false;
      throw error;
    }
    if (answer.ok) place.permit = answer.permit;
    else place.out = false;
    return answer;
  };
  const giveBack = (input: ReleaseInput, call: () => Promise<ReleaseResult>): Promise<ReleaseResult> => {
    const released = call();
    const place = last;
    if (place !== null && place.permit !== null && samePermit(place.permit, input.permit)) {
      place.back = released.then(
        (r) => {
          if (r.released && !input.upstreamMayStillWork) place.out = false;
        },
        () => {},
      );
    }
    return released;
  };
  const endpoints: EndpointLocator = (name, region): EndpointShardRpc => {
    const shard = inner(name, region);
    return {
      acquire: (input) => take(() => shard.acquire(input), false),
      acquireExempt: (input) => take(() => shard.acquireExempt?.(input) ?? lacksCall("acquireExempt"), true),
      async reserveRetry(input) {
        if (last?.out === true) return { ok: false, reason: "retry_concurrency", viewVersion: 0, shardsPerRegion: 0 };
        return shard.reserveRetry(input);
      },
      release: (input) => giveBack(input, () => shard.release(input)),
      releaseExempt: (input) => giveBack(input, () => shard.releaseExempt?.(input) ?? lacksCall("releaseExempt")),
      releaseRetry: (input) => shard.releaseRetry(input),
      note: (input) => shard.note(input),
      probeAnswered: (permit) => shard.probeAnswered(permit),
      probeSent: (permit) => shard.probeSent(permit),
    };
  };
  return {
    endpoints,
    async lastBack() {
      await last?.back;
    },
  };
}
