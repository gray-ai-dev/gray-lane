/**
 * Optional chat capabilities that suppliers can opt in to testing and declaring on an enabled direct endpoint.
 * Kept import-free so the frontend bundle, OpenAPI generator, and workers share one definition without pulling
 * server-only dependencies into browser builds.
 */
export const PROBEABLE_CAPABILITIES = ["tools", "structured_output", "reasoning", "vision"] as const;
export type ProbeableCapability = (typeof PROBEABLE_CAPABILITIES)[number];
