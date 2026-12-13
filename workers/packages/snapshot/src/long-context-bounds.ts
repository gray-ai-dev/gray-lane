/**
 * The bounds of a long-context tier's threshold (input tokens), the offer's (`offers.ts` `longContextValid`) and a
 * private pool overlay's (`rate-overlay.ts`). Zero dependencies, so the console's OpenAPI contract can import it.
 */
export const MIN_LONG_CONTEXT_THRESHOLD = 1_000;
export const MAX_LONG_CONTEXT_THRESHOLD = 100_000_000;
