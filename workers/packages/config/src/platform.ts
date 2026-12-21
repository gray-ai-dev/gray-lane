/**
 * What a Durable Object call's error says about the object (docs/request-path-availability.md section 1.2, P3, P7, P8): the
 * request path's callers decide by it where their next try goes (M4).
 */

function hasBridgeResetTrue(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as { bridgeReset?: unknown }).bridgeReset === true;
}

const CODE_UPDATED_RESET_MESSAGE = "Durable Object reset because its code was updated";
const STORAGE_RESET_PREFIXES = [
  "Internal error in Durable Object storage caused object to be reset",
  "Internal error while starting up Durable Object storage caused object to be reset",
  "Durable Object storage operation exceeded timeout which caused object to be reset",
] as const;

function errorText(error: unknown): string {
  const raw = error instanceof Error ? error.message : typeof error === "string" ? error : "";
  return raw.startsWith("Error: ") ? raw.slice("Error: ".length) : raw;
}

/**
 * The object was reset because its Worker code was updated during a deploy
 * ("Durable Object reset because its code was updated.", https://developers.cloudflare.com/durable-objects/observability/troubleshooting/).
 * Excludes `.overloaded === true` and storage resets (which remain error-level).
 */
export function durableObjectCodeUpdatedReset(error: unknown): boolean {
  if (durableObjectOverloaded(error)) return false;
  return errorText(error).startsWith(CODE_UPDATED_RESET_MESSAGE);
}

/**
 * The object was reset, in the platform's own words: a deploy reached it ("Durable Object reset because its code was
 * updated.", https://developers.cloudflare.com/durable-objects/observability/troubleshooting/), its storage failed or
 * timed out ("Internal error in Durable Object storage caused object to be reset.", staging 2026-10-29 05:24:13Z;
 * "Internal error while starting up Durable Object storage caused object to be reset.", production 2026-11;
 * "Durable Object storage operation exceeded timeout which caused object to be reset."), or the lane bridge propagated
 * a DO reset via `.bridgeReset === true`. It restarts at once with its storage, so the next try may go to the same
 * object, once, on a new stub (P7). Any other failure (a lost connection, an overloaded object, no answer) may leave
 * it stalled or alive with the call taken.
 */
export function durableObjectReset(error: unknown): boolean {
  if (durableObjectOverloaded(error)) return false;
  if (hasBridgeResetTrue(error)) return true;
  if (durableObjectCodeUpdatedReset(error)) return true;
  const message = errorText(error);
  return STORAGE_RESET_PREFIXES.some((prefix) => message.startsWith(prefix));
}

/**
 * The object is overloaded: "Errors with the property .overloaded set to True should not be retried" there
 * (https://developers.cloudflare.com/durable-objects/best-practices/error-handling/). The next try goes to another object.
 */
export function durableObjectOverloaded(error: unknown): boolean {
  return typeof error === "object" && error !== null && (error as { overloaded?: unknown }).overloaded === true;
}

/**
 * The callee is of a Worker version before the method: workerd refuses the call ("The RPC receiver does not implement the
 * method "x".") before any of the object's code runs, so the call did nothing (rpc.ts, `ADDED_CALLS`).
 */
export function rpcMethodMissing(error: unknown, method: string): boolean {
  const text = errorText(error).replace(/^TypeError: /, "");
  return text.startsWith(`The RPC receiver does not implement the method "${method}"`) || text.startsWith(`The RPC receiver does not implement "${method}"`);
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
