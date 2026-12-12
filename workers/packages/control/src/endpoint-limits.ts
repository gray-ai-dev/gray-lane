/**
 * An endpoint's registration limits (endpoint.ts `validateEndpoint`). This file imports nothing, so the console pages
 * hold a provider to the same limit while the models are chosen (frontend/src/runtime/onboarding-models.ts).
 */

/** The most mappings one endpoint may hold: a check run covers at most this many (console verification `MAX_MAPPINGS`). */
export const MAX_ENDPOINT_MAPPINGS = 32;
export const MAPPINGS_RULE = `An endpoint holds at most ${MAX_ENDPOINT_MAPPINGS} model mappings. Register the other models on another endpoint with the same base URL and credential.`;
