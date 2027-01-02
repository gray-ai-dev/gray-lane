import type { StackVendorError } from "./stack-health.ts";

/** Per-route relay-stack account-health summary exposed on `GET /api/v1/provider/routes`. */
export interface StackRouteAccountHealth {
  /** Total panel accounts on this relay's vendor that list this route's upstream model (active + paused). */
  readonly total: number;
  /** Active (`status = 'active'`) panel accounts listing this upstream model. */
  readonly active: number;
  /** Active accounts freshly confirmed answering this model, or null when the VM has not reported freshly. */
  readonly serving: number | null;
  /** Active accounts needing re-login or fresh credentials (dead grant, failed renewal, expired token, auth hold/cool, waiting login/seal). */
  readonly needs_relogin: number;
  /** Subset of `needs_relogin` whose renewal or token failed with a dead-grant / revoked OAuth error (`invalid_grant`, `token_revoked`, etc.). */
  readonly invalid_grant: number;
  /** Active non-answering accounts structurally unable to serve (non-auth hold, proxy failing, excluded config/proxy); excludes brief rate limits/cooldowns. */
  readonly degraded: number;
  /** Accounts explicitly paused in the panel (`total - active`). */
  readonly paused: number;
  /** Whether the relay VM has reported state at least once. */
  readonly reported: boolean;
}

const DEAD_GRANT_VENDOR_ERROR_LIST = [
  "invalid_grant",
  "refresh_token_expired",
  "refresh_token_reused",
  "refresh_token_invalidated",
] as const satisfies readonly StackVendorError[];

/** OAuth renewal vendor errors that mean the refresh token is permanently unusable until re-sign-in. */
export const DEAD_GRANT_VENDOR_ERRORS: ReadonlySet<string> = new Set<string>(DEAD_GRANT_VENDOR_ERROR_LIST);

export interface StackLoginHealthInput {
  readonly by?: string;
  readonly state?: string;
  readonly failures?: number;
  readonly last?: { readonly outcome?: string } | null;
  readonly has_refresh_token?: boolean;
  readonly vendor_error?: string;
  readonly auth_refusal?: string;
  readonly renewals?: readonly { readonly result?: string }[];
}

export interface BrokenSignInResult {
  readonly broken: boolean;
  readonly invalidGrant: boolean;
  readonly vendorError: string | null;
}

/**
 * Pure detector for an in-VM OAuth sign-in that needs operator re-login.
 *
 * Respects the 5-minute pre-expiry clock flip (`login.state === "needed"` with zero failures and no vendor/auth error
 * is NOT broken). Flags dead-grant `vendor_error` (`invalid_grant`, `refresh_token_expired`, `refresh_token_reused`,
 * `refresh_token_invalidated`) or `auth_refusal === "revoked"` immediately even while the active access token is valid.
 */
export function brokenSignInOf(login: StackLoginHealthInput | null | undefined): BrokenSignInResult {
  if (login === null || login === undefined || login.by !== "relay") {
    return { broken: false, invalidGrant: false, vendorError: null };
  }
  const vendorError = login.vendor_error && login.vendor_error !== "other" ? login.vendor_error : null;
  const deadGrant =
    (login.vendor_error !== undefined && DEAD_GRANT_VENDOR_ERRORS.has(login.vendor_error)) ||
    login.auth_refusal === "revoked";
  const lastRenewalRefused = login.renewals?.at(-1)?.result === "refused";
  const failedNeeded =
    login.state === "needed" &&
    ((login.failures ?? 0) > 0 ||
      login.last?.outcome === "failed" ||
      login.has_refresh_token === false ||
      login.vendor_error !== undefined ||
      login.auth_refusal !== undefined ||
      lastRenewalRefused);
  return {
    broken: deadGrant || failedNeeded,
    invalidGrant: deadGrant,
    vendorError,
  };
}
