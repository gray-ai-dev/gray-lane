/**
 * Canonical origin-change predicate shared by the console backend (`src/provider/endpoints.ts`) and the
 * frontend (`frontend/src/runtime/endpoint-protocols.ts`). Zero dependencies so frontend builds and tests
 * can import it directly without pulling in `workers/node_modules`.
 *
 * Trust boundary: the normalized HTTP(S) origin (`scheme://host:port`) is the upstream credential boundary.
 * Path-only `base_url` edits (such as appending `/v1`) and `native_path` edits stay within the same origin
 * and are therefore not credential-bound; changing scheme, host, or non-default port crosses the boundary
 * and requires re-supplying the upstream credential.
 */

/** Normalized HTTP(S) origin (`scheme + host + port`), or null when `url` is not a valid HTTP(S) URL. */
function normalizedHttpOrigin(url: string): string | null {
  try {
    const parsed = new URL(url.trim());
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;
    return parsed.origin === "null" ? null : parsed.origin;
  } catch {
    return null;
  }
}

/**
 * Whether editing an endpoint's `base_url` from `beforeUrl` to `afterUrl` changes its normalized HTTP(S)
 * origin (scheme + host + port). Same-origin path changes (e.g. appending `/v1`), default-port forms
 * (`:443` for `https`, `:80` for `http`), and host-case differences return `false`; scheme, host, or port
 * changes (and unparseable or non-HTTP(S) URLs, fail-closed) return `true`.
 */
export function isEndpointOriginChange(beforeUrl: string, afterUrl: string): boolean {
  const beforeOrigin = normalizedHttpOrigin(beforeUrl);
  const afterOrigin = normalizedHttpOrigin(afterUrl);
  if (beforeOrigin === null || afterOrigin === null) return true;
  return beforeOrigin !== afterOrigin;
}
