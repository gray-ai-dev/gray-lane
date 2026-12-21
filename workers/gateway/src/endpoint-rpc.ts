import type { LocationHint } from "@gray/config/gateway";
import type { AcquireInput, AcquireResult, NoteInput, PermitToken, ReleaseInput, ReleaseResult, RetryReleaseInput, RetryReserveInput, RetryReserveResult } from "@gray/endpoint";

// Shared with the remote transport. Local request admission never crosses the RPC boundary.
export interface EndpointShardRpc {
  acquire(input: AcquireInput): Promise<AcquireResult>;
  release(input: ReleaseInput): Promise<ReleaseResult>;
  /**
   * A ModelTrace fingerprint probe's permit (@gray/endpoint EndpointShardCore `acquireExempt`), and its way back. A shard
   * of a Worker version before them has neither and a caller has to answer that (`lacksCall`), never with `acquire`.
   */
  acquireExempt?(input: AcquireInput): Promise<AcquireResult>;
  releaseExempt?(input: ReleaseInput): Promise<ReleaseResult>;
  reserveRetry(input: RetryReserveInput): Promise<RetryReserveResult>;
  releaseRetry(input: RetryReleaseInput): Promise<void>;
  note(input: NoteInput): Promise<void>;
  probeAnswered(permit: PermitToken): Promise<void>;
  probeSent(permit: PermitToken): Promise<void>;
}

/** What workerd answers a call of a method its callee's Worker version does not have (@gray/config `rpcMethodMissing`). */
export function lacksCall(method: keyof EndpointShardRpc): Promise<never> {
  return Promise.reject(new TypeError(`The RPC receiver does not implement the method "${method}".`));
}

/** A stub for the shard named `name`, created in `region` so it lives there (C51). Fresh per call: a stub breaks when its object restarts. */
export type EndpointLocator = (name: string, region: LocationHint) => EndpointShardRpc;
