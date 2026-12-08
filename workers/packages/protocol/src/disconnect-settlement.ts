/**
 * Pure zero-dependency decision table for streaming client-disconnect settlement (CASE-05).
 *
 * Kept free of workspace imports so `scripts/check-lean.mjs` executes it directly against
 * `specs/lean/GraySpecs/SettlementMatrix.lean` without requiring workspace resolution.
 */

/**
 * Inputs to the canonical streaming disconnect settlement decision table.
 *
 * - `clientLeft`: the client disconnected or stalled past its read timeout.
 * - `upstreamFinished`: the upstream stream reached its terminal end (including within the post-disconnect drain window).
 * - `hasFinalUsage`: the upstream stream reported complete final usage (`StreamObserver.finalUsageSeen`).
 * - `upstreamAlive`: the upstream was still actively sending non-keepalive payload (non-whitespace
 *   output deltas or encrypted reasoning items) after the client left and within the drain liveness
 *   silence bound (stalled or silent upstreams are false).
 * - `hasProducedUsage`: non-zero produced input and/or output token usage is available to settle.
 * - `stackPeer`: whether the attempt ran over a confidential-lane stack peer hop. Under server-side
 *   billing, active unfinished stack-peer streams settle their entry-observed produced tokens from
 *   egress-attested `data` frames just like direct routes (every `data` frame on the hop was already
 *   verified by the stack VM's egress feed and pinned TLS session, and `lane-verify` validates
 *   `served_as: "client_left"` as a partial outer receipt).
 */
export interface DisconnectSettlementInput {
  readonly clientLeft: boolean;
  readonly upstreamFinished: boolean;
  readonly hasFinalUsage: boolean;
  readonly upstreamAlive: boolean;
  readonly hasProducedUsage: boolean;
  readonly stackPeer: boolean;
}

/**
 * Outcome of the canonical disconnect settlement decision table:
 * - `settle_final_usage`: settle full authoritative upstream usage from the finished stream.
 * - `settle_partial_produced`: client disconnected while an active upstream (direct or stack-peer)
 *   was still producing past the drain window; settle input plus produced output tokens (capped at the hold).
 * - `release_hold`: release the hold for $0 (upstream stalled/failed, missing final usage, or zero
 *   produced tokens).
 */
export type DisconnectSettlementAction = "settle_final_usage" | "settle_partial_produced" | "release_hold";

/**
 * Total pure 64-cell decision table over
 * `(clientLeft x upstreamFinished x hasFinalUsage x upstreamAlive x hasProducedUsage x stackPeer)`.
 * Never charges a stalled/failed upstream and bills active produced output on both direct and
 * confidential-lane stack-peer hops.
 *
 * Seam notes (matching `specs/lean/GraySpecs/SettlementMatrix.lean` `disconnect_early_cut_16_cells`):
 * - `settle_final_usage` runs on the normal stream-completion path (`relay.ts` `eof`/`terminalComplete`);
 *   the early-disconnect `left()` call site exercises the 16-cell slice `clientLeft=true, upstreamFinished=false`.
 * - `upstreamAlive` requires actual growth of live produced output (`liveOutputProgressBytes`:
 *   non-whitespace text/reasoning/tool deltas or encrypted reasoning items) after `presence.gone`
 *   within `drainLivenessSilenceMs(drainMs)`.
 * - Still-free disconnects after content (including unbilled stack-peer releases, model-API streams,
 *   and buffered responses) are protected outside this table by the per-key ratio-based free-disconnect
 *   guard in `AccountShard` / `AccountRoot`.
 */
export function disconnectSettlementDecision(input: DisconnectSettlementInput): DisconnectSettlementAction {
  if (input.upstreamFinished && input.hasFinalUsage) return "settle_final_usage";
  if (input.clientLeft && !input.upstreamFinished && input.upstreamAlive && input.hasProducedUsage) {
    return "settle_partial_produced";
  }
  return "release_hold";
}
