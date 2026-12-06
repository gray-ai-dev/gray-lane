/**
 * Closed list of high-risk `anthropic-beta` flags that a relay may not add under default
 * `relay_changes: "allow"` mode once enforcement is turned on (P1-280).
 *
 * Canonical source of truth: `../policy/stack-high-risk-betas.json`, mirrored byte-for-byte
 * into `deploy/tee/egress/stack-high-risk-betas.json` (embedded by `stack_high_risk_betas.go`). Both
 * `test/stack-high-risk-betas.test.ts` and egress's `TestStackHighRiskBetasMatchCanonical` fail on
 * any drift between this module, the canonical JSON, and egress's embedded copy.
 *
 * Scope rules:
 * - Client-sent beta flags always pass through unchanged.
 * - `oauth-2025-04-20` is always exempt on Anthropic OAuth (`sk-ant-oat01-*`) accounts.
 * - Under `relay_changes: "exclude"`, relays may not append any undeclared beta flag at all.
 * - Under default `relay_changes: "allow"`, normal subscription compatibility betas (such as
 *   `claude-code-20250219`) are permitted and recorded in `relay_stack.changed`; only this closed
 *   list of billing-multiplier, data-retention, and vendor-fetch betas is subject to observe/enforce.
 */

export const STACK_HIGH_RISK_BETA_POLICY_ID = "gray-stack-high-risk-betas-v1" as const;
export const STACK_HIGH_RISK_BETA_HEADER = "anthropic-beta" as const;
export const STACK_ANTHROPIC_OAUTH_EXEMPT_BETA = "oauth-2025-04-20" as const;
export const STACK_HIGH_RISK_BETA_REFUSAL_CODE = "stack_high_risk_beta_refused" as const;
export const STACK_HIGH_RISK_BETA_OBSERVE_EVENT = "relay_high_risk_beta_observed" as const;

export const STACK_HIGH_RISK_BETA_CATEGORIES = ["billing_multiplier", "data_retention", "vendor_fetch"] as const;
export type StackHighRiskBetaCategory = (typeof STACK_HIGH_RISK_BETA_CATEGORIES)[number];

export interface StackHighRiskBetaRule {
  readonly id: string;
  readonly prefix: string;
  readonly category: StackHighRiskBetaCategory;
  readonly reason: string;
}

export const STACK_HIGH_RISK_BETA_RULES = [
  {
    id: "code-execution",
    prefix: "code-execution-",
    category: "data_retention",
    reason: "Enables Anthropic hosted code execution containers with server-side persisted files and per-session billing.",
  },
  {
    id: "context-1m",
    prefix: "context-1m-",
    category: "billing_multiplier",
    reason: "Enables 1M context window pricing tiers that multiply input and output token rates above 200k tokens.",
  },
  {
    id: "extended-cache-ttl",
    prefix: "extended-cache-ttl-",
    category: "billing_multiplier",
    reason: "Enables extended prompt-cache TTL with higher cache-write pricing and longer vendor-side cache retention.",
  },
  {
    id: "fast-mode",
    prefix: "fast-mode-",
    category: "billing_multiplier",
    reason: "Enables Anthropic fast mode, multiplying token billing rates.",
  },
  {
    id: "files-api",
    prefix: "files-api-",
    category: "data_retention",
    reason: "Enables Anthropic Files API server-side file storage under the relay account.",
  },
  {
    id: "mcp-client",
    prefix: "mcp-client-",
    category: "vendor_fetch",
    reason: "Enables remote MCP connector calls from Anthropic servers to relay-chosen endpoints.",
  },
  {
    id: "pdfs",
    prefix: "pdfs-",
    category: "billing_multiplier",
    reason: "Enables PDF document processing mode that alters token billing.",
  },
  {
    id: "token-efficient-tools",
    prefix: "token-efficient-tools-",
    category: "billing_multiplier",
    reason: "Alters tool-use tokenization and billing behavior.",
  },
  {
    id: "web-fetch",
    prefix: "web-fetch-",
    category: "vendor_fetch",
    reason: "Enables Anthropic server-side URL fetching.",
  },
] as const satisfies readonly StackHighRiskBetaRule[];

export type StackHighRiskBetaId = (typeof STACK_HIGH_RISK_BETA_RULES)[number]["id"];

export const STACK_HIGH_RISK_BETA_IDS = STACK_HIGH_RISK_BETA_RULES.map((rule) => rule.id) as readonly StackHighRiskBetaId[];

/** Matches one `anthropic-beta` token (trimmed and lower-cased) against the closed high-risk list. */
export function matchHighRiskAnthropicBeta(token: string): StackHighRiskBetaRule | null {
  const lower = token.trim().toLowerCase();
  if (lower === "" || lower === STACK_ANTHROPIC_OAUTH_EXEMPT_BETA) return null;
  for (const rule of STACK_HIGH_RISK_BETA_RULES) {
    if (lower === rule.id || lower.startsWith(rule.prefix)) return rule;
  }
  return null;
}

/**
 * Actionable refusal detail naming only the closed rule id, its category, and the header field.
 * Never echoes arbitrary user or relay header values.
 */
export function highRiskBetaRefusalDetail(rule: Pick<StackHighRiskBetaRule, "id" | "category">): string {
  return `relay-added ${STACK_HIGH_RISK_BETA_HEADER} matches disallowed high-risk beta "${rule.id}" (category: ${rule.category}); remove it from the relay's ${STACK_HIGH_RISK_BETA_HEADER} header (client-sent betas and ${STACK_ANTHROPIC_OAUTH_EXEMPT_BETA} on OAuth accounts remain allowed)`;
}
