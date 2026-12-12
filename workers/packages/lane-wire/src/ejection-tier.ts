import type { StackViolation } from "./stack-report.ts";

/**
 * Pure, zero-dependency fail-closed relay violation tier classifier shared by gray-console and
 * gray-gateway (docs/design/relay-ejection.md).
 *
 * Kept free of runtime imports (type-only imports only) so `scripts/check-lean.mjs` can load it
 * directly in Node without `workers/node_modules`.
 */

/**
 * Closed set of `stack_rewrite_refused` body fields that use the sliding-window threshold tier instead of immediate
 * 1-strike ejection when the reporting stack declares `tools_url_subfields: true`. Fail-closed: ONLY non-URL kept-tool
 * refusals reported as `/tools` with `tools_url_subfields === true` enter this tier. Unflagged `/tools` refusals from
 * un-upgraded stacks, URL-bearing kept-tool sub-fields (`/tools/mcp`, `/tools/web_fetch`), answer mismatches, header
 * refusals (`stack_header_refused`), protected top-level members (`/model`, `/models`, `/store`, `/background`,
 * `/conversation`, `/container`, `/stream`, `/stream_options`, `/mcp_servers`, ...), and any unknown field remain
 * immediate 1-strike.
 */
export const THRESHOLD_TIER_FIELDS: ReadonlySet<string> = new Set(["/tools"]);

export type EjectionTier = "immediate" | "threshold";

/** Pure fail-closed classification of a violation into `immediate` (1-strike) or `threshold` (sliding window). */
export function violationEjectionTier(
  violation: Pick<StackViolation, "kind" | "code" | "field" | "tools_url_subfields">,
): EjectionTier {
  if (
    violation.kind === "request" &&
    violation.code === "stack_rewrite_refused" &&
    violation.tools_url_subfields === true &&
    violation.field !== null &&
    THRESHOLD_TIER_FIELDS.has(violation.field)
  ) {
    return "threshold";
  }
  return "immediate";
}
