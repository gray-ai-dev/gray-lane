/**
 * The answer of a request resolved into a private pool that the pool cannot serve now (serve-model.ts, admission.ts).
 */
import { ApiError } from "@gray/errors";
import type { RoutingPoolRefusal, RoutingPoolRefusalReason } from "@gray/routing";

/**
 * A request resolved into a group that no route of it can serve now: 503 with Retry-After, never a public route, which
 * would change both its price and its privacy (a paused group, the model's overlays paused, its reserved routes absent: a
 * reserved section the snapshot's size budget dropped, @gray/snapshot `enforceSnapshotSizeBudget`). The one exception is
 * a group whose RFQ allows public fallback (`serveModel`'s `poolFallback`), on confidential routes alone when it asked
 * for confidential delivery. The pool's reservation refused at admission (its loss cap or budget, admission.ts) gets
 * the same answer, but for its capacity in a pool that allows public fallback (`pool_capacity_saturated`).
 */
export function poolUnavailable(): ApiError {
  return new ApiError(503, "private_pool_unavailable").withRetryAfter(POOL_UNAVAILABLE_RETRY_SECONDS);
}

/**
 * `poolUnavailable` for a request `poolId` covers, its reason kept for the routing record's `pool_refusal` (operators
 * only, never the customer's view or the answer).
 */
export function poolRefused(run: { readonly routing: { poolRefusal: RoutingPoolRefusal | null } }, poolId: string, reason: RoutingPoolRefusalReason): ApiError {
  run.routing.poolRefusal = { pool_id: poolId, reason };
  return poolUnavailable();
}

/** The Retry-After of `poolUnavailable`, as a model without a live provider gets (resolution.ts `noProvider`). */
const POOL_UNAVAILABLE_RETRY_SECONDS = 60n;

/** A fallback price cap as the customer reads it: a multiple of the reference price, at most four decimals ("1.25x"). */
export function fallbackCapText(multiple: number): string {
  return `${Number(multiple.toFixed(4))}x`;
}

/**
 * `poolRefused` for a request its pool let go public that its fallback price cap left no public route for
 * (`fallback_price_cap`: every public route costs more than the cap, the request's own cap not lower) or could not be
 * applied to (`fallback_no_reference`: the model has no reference price). The answer names the cap and where the buyer
 * changes it; it is never served above the cap.
 */
export function poolFallbackCapRefused(
  run: { readonly routing: { poolRefusal: RoutingPoolRefusal | null } },
  poolId: string,
  reason: "fallback_price_cap" | "fallback_no_reference",
  multiple: number,
): ApiError {
  const cap = fallbackCapText(multiple);
  return poolRefused(run, poolId, reason).withMessage(
    reason === "fallback_price_cap"
      ? `Public providers of this model cost more than this private pool's fallback cap (${cap} the model's reference price). Raise the cap in the pool's settings under Private pools, or retry after the time in Retry-After.`
      : `This model has no reference price yet, so this private pool's fallback cap (${cap}) cannot be applied to public providers. Retry after the time in Retry-After, or contact Gray operations.`,
  );
}
