/**
 * The answer of a request resolved into a private pool that the pool cannot serve now (serve-model.ts, admission.ts).
 */
import { ApiError } from "@gray/errors";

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

/** The Retry-After of `poolUnavailable`, as a model without a live provider gets (resolution.ts `noProvider`). */
const POOL_UNAVAILABLE_RETRY_SECONDS = 60n;
