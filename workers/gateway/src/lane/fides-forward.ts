/**
 * The one place the gateway makes a request for an attested upstream of the `fides-cvm/v1` protocol, which the entry's
 * egress serves as `POST /fides/<route id>/v1/chat/completions` (deploy/tee/egress/fides_tunnel.go). Such an upstream
 * keeps one prompt cache per `cache_salt` member of the body, and requests without one share a cache across every
 * caller of the provider key. Every Gray workspace reaches it on one key, so each request has to carry its workspace's
 * own salt: `fidesForward` adds the op that writes it, and it is the only code that names the egress path, so nothing
 * can send to that path without the salt (test/lane-hooks/fides-forward.test.ts holds the path to this file).
 *
 * The salt is the attempt's cache scope token, derived here (cache-scope.ts, `deriveCacheScope`) and nowhere else for
 * this path: 128 bits of `HMAC(k_scope, upstream id, workspace id)` as 22 base64url characters, so it differs per
 * workspace and per upstream, and a failover to another upstream derives that upstream's own. A caller cannot hand in
 * a token of its own. The op goes in with the attempt's other ops, before
 * the forwarded body is hashed, and its event carries the value in clear under `gray-lane-rewrites-v5`, so the
 * customer's verifier replays it. A client's own top-level `cache_salt`, in any spelling of the name, is replaced
 * (`set_member`); a body naming it twice is refused by the byte layer (`duplicate_key`); a nested member of that name
 * is the client's content and stays.
 *
 * The value is in clear (ruled 2026-12-24) because a fides attempt's receipt is read only by the workspace that owns
 * it: the entry calls the upstream itself, never through a peer, and receipts are owner-checked. A change that lets a
 * peer serve a fides attempt, or shows a fides receipt to anyone else, has to revisit that first, because the value
 * would then name a workspace to a reader outside it.
 */
import { get, isObject, type Json } from "@gray/json";
import type { GrayRewriteOp } from "@gray/lane";
import { CACHE_SCOPE_TOKEN_PATTERN, cacheScopeSha256, deriveCacheScope, type CacheScopeToken } from "./cache-scope.ts";

/** The body member an attested `fides-cvm/v1` upstream keys its prompt cache on. */
export const FIDES_CACHE_SALT_MEMBER = "cache_salt";
export const FIDES_CACHE_SALT_PATH = `/${FIDES_CACHE_SALT_MEMBER}`;

/** The egress's grammar for a route id (endpoint_routes.go `validRouteID`): 1 to 64 of `a-z`, `0-9`, `_`, `-`. */
const ROUTE_ID_PATTERN = /^[a-z0-9_-]{1,64}$/;

export type FidesForwardRefusal = "not_chat" | "route_id_invalid" | "cache_scope_invalid" | "cache_salt_already_written";

/** What the attempt's cache scope is derived from: the entry's `k_scope`, the upstream's id and the caller's workspace. */
export interface FidesScopeInput {
  readonly key: Uint8Array | undefined;
  readonly upstreamId: string;
  readonly workspaceId: string | undefined;
}

export type FidesForward =
  | {
      readonly ok: true;
      /** The egress path to send to. */
      readonly path: string;
      /** The attempt's ops with the salt op last; their policy is gray-lane-rewrites-v5 (plan.ts `rewritePolicyOf`). */
      readonly ops: readonly GrayRewriteOp[];
    }
  | { readonly ok: false; readonly reason: FidesForwardRefusal };

/**
 * The path and ops of one attempt to a `fides-cvm/v1` upstream, or why it must not be sent. `body` is the client's
 * parsed body (its top-level members at least), `ops` the attempt's other ops on it, `scope` what the attempt's cache
 * scope is derived from. Without a scope there is no request: an unsalted one would share the provider key's cache.
 */
export function fidesForward(input: {
  readonly protocol: string;
  readonly routeId: string;
  readonly body: Json;
  readonly ops: readonly GrayRewriteOp[];
  readonly scope: FidesScopeInput;
}): FidesForward {
  if (input.protocol !== "open_ai_chat") return { ok: false, reason: "not_chat" };
  if (!ROUTE_ID_PATTERN.test(input.routeId)) return { ok: false, reason: "route_id_invalid" };
  const scope = scopeOf(input.scope);
  if (scope === null) return { ok: false, reason: "cache_scope_invalid" };
  if (input.ops.some((op) => op.path === FIDES_CACHE_SALT_PATH)) return { ok: false, reason: "cache_salt_already_written" };
  const present = isObject(input.body) && get(input.body, FIDES_CACHE_SALT_MEMBER) !== undefined;
  const salt: GrayRewriteOp = { op: present ? "set_member" : "insert_member", path: FIDES_CACHE_SALT_PATH, value: scope.token };
  return { ok: true, path: `/fides/${input.routeId}/v1/chat/completions`, ops: [...input.ops, salt] };
}

function scopeOf(input: FidesScopeInput): CacheScopeToken | null {
  const { key, upstreamId, workspaceId } = input;
  if (key === undefined || key.length !== 32 || upstreamId.length === 0 || workspaceId === undefined || workspaceId.length === 0) return null;
  const scope = deriveCacheScope(key, upstreamId, workspaceId);
  return CACHE_SCOPE_TOKEN_PATTERN.test(scope.token) && cacheScopeSha256(scope.token) === scope.sha256 ? scope : null;
}

/**
 * The one fetch that sends to a `fides-cvm/v1` upstream: POST to a path `fidesForward` returns, through egress at
 * `origin` (attested-upstream.ts `ATTESTED_ORIGIN`), and nothing else. The path is judged as egress will parse it; `attest` is egress's own and never a route id.
 */
export function fidesSend(egress: (input: string, init: RequestInit) => Promise<Response>, origin: string): (path: string, init: RequestInit) => Promise<Response> {
  return (path, init) => {
    if (!fidesSendPathAllowed(path) || (init.method ?? "GET").toUpperCase() !== "POST") return Promise.reject(new Error("fides_send_path_refused"));
    return egress(`${origin}${path}`, init);
  };
}

export function fidesSendPathAllowed(path: string): boolean {
  const parts = path.split("/");
  const id = parts[2] ?? "";
  return parts.length === 6 && parts[0] === "" && parts[1] === "fides" && ROUTE_ID_PATTERN.test(id) && id !== "attest" && parts[3] === "v1" && parts[4] === "chat" && parts[5] === "completions";
}
