import { ApiError } from "@gray/errors";
import { effectiveKeyState } from "@gray/snapshot";
import type { KeyRecord } from "./snapshot.ts";

/**
 * The API key a request presents, and what the key snapshot says about it
 * (crates/gray-gateway/src/inference.rs `presented_key`, `authenticate`, `key_refusal`,
 * `key_state`). The key itself is never stored or logged: the snapshot is keyed by its SHA-256.
 */

/**
 * Whether `url` carries a query-string API key credential (`?key=...` or `?api_key=...`, case-insensitive and percent-decoded).
 * Query credentials leak through URL logs and proxies and are refused consistently across every API route.
 */
export function hasQueryCredentials(url: URL): boolean {
  for (const name of url.searchParams.keys()) {
    const lower = name.toLowerCase();
    if (lower === "key" || lower === "api_key") return true;
  }
  return false;
}

/** How every Gray API key token starts (`gray_control::create_api_key`). */
export const GRAY_KEY_PREFIX = "gray_key_";

export type KeyScheme = "bearer" | "x-api-key" | "x-goog-api-key" | "x-gray-key-sha256";

export interface PresentedKey {
  readonly token: string;
  readonly scheme: KeyScheme;
}

function header(headers: Headers, name: string): string | undefined {
  const value = headers.get(name)?.trim();
  return value === undefined || value === "" ? undefined : value;
}

/**
 * `presented_key`: `Authorization: Bearer <key>` (the scheme in any case), else `x-api-key`, else
 * `x-goog-api-key`. A Bearer token that is not a Gray key gives way to a Gray key in `x-api-key`
 * (Claude Code sends a leftover `ANTHROPIC_AUTH_TOKEN` as the Bearer token beside its key helper's
 * Gray key). An `Authorization` header that is not a bearer key is refused only when no other key
 * header is present.
 */
export function presentedKey(headers: Headers): PresentedKey | ApiError {
  const authorization = header(headers, "authorization");
  let bearer: string | undefined;
  if (authorization !== undefined) {
    const at = authorization.search(/\s/);
    if (at > 0) {
      const scheme = authorization.slice(0, at);
      const token = authorization.slice(at + 1).trim();
      if (scheme.toLowerCase() === "bearer" && token !== "" && !token.includes(" ")) bearer = token;
    }
  }
  const apiKey = header(headers, "x-api-key");
  if (bearer !== undefined && apiKey !== undefined && !bearer.startsWith(GRAY_KEY_PREFIX) && apiKey.startsWith(GRAY_KEY_PREFIX)) {
    return { token: apiKey, scheme: "x-api-key" };
  }
  if (bearer !== undefined) return { token: bearer, scheme: "bearer" };
  if (apiKey !== undefined) return { token: apiKey, scheme: "x-api-key" };
  const goog = header(headers, "x-goog-api-key");
  if (goog !== undefined) return { token: goog, scheme: "x-goog-api-key" };
  return new ApiError(401, authorization !== undefined ? "malformed_authorization_header" : "missing_api_key");
}

const encoder = new TextEncoder();

/** The snapshot's key for a token: lowercase hex SHA-256 of its bytes, as the server's `authenticate`. */
export async function keyHash(token: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(token)));
  return [...digest].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function pad(n: number): string {
  return String(n).padStart(2, "0");
}

/** Formats a 401 `api_key_expired` refusal for an expiry Unix timestamp in seconds (`%Y-%m-%d %H:%M UTC` + RFC 3339 meta). */
export function expiredKeyRefusal(expiresAt: number): ApiError {
  const at = new Date(expiresAt * 1000);
  const valid = !Number.isNaN(at.getTime());
  // chrono's `%Y-%m-%d %H:%M UTC` and `to_rfc3339` (`+00:00`, whole seconds).
  const date = valid ? `${at.getUTCFullYear()}-${pad(at.getUTCMonth() + 1)}-${pad(at.getUTCDate())} ${pad(at.getUTCHours())}:${pad(at.getUTCMinutes())} UTC` : String(expiresAt);
  const rfc3339 = valid ? `${at.toISOString().slice(0, 19)}+00:00` : null;
  return new ApiError(401, "api_key_expired").withMessage(`This API key expired on ${date}. Create a new key.`).withMeta("expired_at", rfc3339);
}

/**
 * `key_state`: why a known key may not send requests at `nowSeconds`, checked in canonical
 * precedence order (`effectiveKeyState`): held by a Viewer, revoked, workspace frozen, disabled, expired.
 * Null when it may.
 */
export function keyRefusal(key: KeyRecord, nowSeconds: number, workspaceKeysFrozen = false): ApiError | null {
  if (key.viewer) return new ApiError(403, "api_key_owner_viewer");
  const state = effectiveKeyState({ revoked: key.revoked, disabled: key.disabled, workspaceKeysFrozen });
  if (state === "revoked") return new ApiError(401, "api_key_revoked");
  if (state === "frozen") return new ApiError(403, "card_keys_frozen");
  if (state === "disabled") return new ApiError(401, "api_key_disabled");
  if (key.expiresAt !== null && key.expiresAt <= nowSeconds) {
    return expiredKeyRefusal(key.expiresAt);
  }
  return null;
}

/** The key's model scope: an empty list allows every model. */
export function modelScopeRefusal(key: KeyRecord, model: string): ApiError | null {
  if (key.models.length === 0 || key.models.includes(model)) return null;
  return new ApiError(403, "model_scope_denied").withMessage(
    `This API key's model scope does not allow \`${model}\` (allowed models: ${key.models.join(", ")}). Edit this key's model access (under Edit > More options > Model access), or use another key.`,
  );
}
