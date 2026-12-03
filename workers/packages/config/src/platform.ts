/**
 * What a Durable Object call's error says about the object (docs/request-path-availability.md section 1.2, P3, P7, P8): the
 * request path's callers decide by it where their next try goes (M4).
 */

function hasBridgeResetTrue(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as { bridgeReset?: unknown }).bridgeReset === true;
}

/**
 * The object was reset, in the platform's own words: a deploy reached it ("Durable Object reset because its code was
 * updated.", https://developers.cloudflare.com/durable-objects/observability/troubleshooting/), its storage failed
 * ("Internal error in Durable Object storage caused object to be reset.", staging 2026-10-29 05:24:13Z), or the lane
 * bridge propagated a DO reset via `.bridgeReset === true`. It restarts at once with its storage, so the next try may go
 * to the same object, once, on a new stub (P7). Any other failure (a lost connection, an overloaded object, no answer)
 * may leave it stalled or alive with the call taken.
 */
export function durableObjectReset(error: unknown): boolean {
  if (durableObjectOverloaded(error)) return false;
  if (hasBridgeResetTrue(error)) return true;
  const message = error instanceof Error ? error.message : "";
  return message.startsWith("Durable Object reset because its code was updated") || message.startsWith("Internal error in Durable Object storage caused object to be reset");
}

/**
 * The object is overloaded: "Errors with the property .overloaded set to True should not be retried" there
 * (https://developers.cloudflare.com/durable-objects/best-practices/error-handling/). The next try goes to another object.
 */
export function durableObjectOverloaded(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as { overloaded?: unknown }).overloaded === true;
}

function hasRetryableTrue(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as { retryable?: unknown }).retryable === true;
}

/**
 * Whether a Durable Object call error is safe to retry once on a fresh stub when the call is a pure read or
 * carries an idempotency key the callee provably deduplicates: Cloudflare marked `.retryable === true` or
 * the error matches a known reset prefix (`durableObjectReset`), and it is NOT marked `.overloaded === true` (P7).
 */
export function durableObjectRetryable(error: unknown): boolean {
  return !durableObjectOverloaded(error) && (hasRetryableTrue(error) || durableObjectReset(error));
}

/**
 * Runs `call()` once, and retries AT MOST ONCE iff `durableObjectRetryable(error)` and `(remainingMs?.() ?? 1) > 0`.
 * `call` MUST obtain a fresh Durable Object stub on each invocation, and callers MUST only wrap pure reads or
 * calls whose callee provably deduplicates a repeat after a lost reply.
 */
export async function retryOnceIfRetryable<T>(call: () => Promise<T>, remainingMs?: () => number): Promise<T> {
  try {
    return await call();
  } catch (error) {
    if (!durableObjectRetryable(error)) throw error;
    if (remainingMs !== undefined && !(remainingMs() > 0)) throw error;
    return await call();
  }
}
