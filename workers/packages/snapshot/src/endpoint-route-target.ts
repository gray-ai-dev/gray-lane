/**
 * The base URL rules of an endpoint route (endpoint-route.ts): the host and path-prefix rules of gray-egress's route
 * rows and the row target of a base URL. This file imports nothing, so the console pages check a base URL by these same
 * rules while it is typed (frontend/src/runtime/endpoint-base-url.ts); endpoint-route.ts re-exports all of it. Its one
 * import, bedrock-host.ts, imports nothing either.
 */

export {
  BEDROCK_REGIONS,
  bedrockEncodedArnPath,
  bedrockHost,
  bedrockModelKind,
  bedrockModelSegment,
  bedrockRuntimeRegion,
  upstreamDialect,
  type BedrockHost,
  type BedrockModelKind,
  type UpstreamDialect,
} from "./bedrock-host.ts";

/**
 * The deployment's own zones, which no row's host may be or be under: the entry's egress runs with
 * `-route-deny-suffix` set to these (deploy/tee/compose.yaml; the gate holds the two together), so no row can point
 * back at Gray.
 */
export const ENTRY_ROUTE_DENY_SUFFIXES: readonly string[] = Object.freeze(["usefallback.com", "gray.ai"]);

/** egress's routeRefusedZones: special-use and private names, none of which is a public provider's API host. */
const REFUSED_ZONES: readonly string[] = ["invalid", "local", "internal", "localhost", "test", "example", "arpa", "onion"];

/** RFC 1035's bounds in text form, as egress applies them. */
const DNS_NAME_MAX_BYTES = 253;
const DNS_LABEL_MAX_BYTES = 63;

/** `validDNSName`: labels of 1-63 of [a-z0-9-], none starting or ending with '-', at most 253 bytes, no empty label. */
function validDnsName(name: string): boolean {
  if (name === "" || name.length > DNS_NAME_MAX_BYTES) return false;
  return name.split(".").every((label) => label !== "" && label.length <= DNS_LABEL_MAX_BYTES && /^[a-z0-9-]+$/.test(label) && !label.startsWith("-") && !label.endsWith("-"));
}

/**
 * `validRouteHost`: a lower-case DNS name of at least two labels whose last label starts with a letter (so no IPv4
 * spelling and no IPv6 literal), no port, no trailing dot, neither a special-use zone nor one of `deny`, nor under one.
 */
export function validRouteHost(host: string, deny: readonly string[]): boolean {
  if (!validDnsName(host)) return false;
  const dot = host.lastIndexOf(".");
  if (dot < 0 || !/^[a-z]$/.test(host.charAt(dot + 1))) return false;
  for (const zone of [...REFUSED_ZONES, ...deny]) {
    if (host === zone || host.endsWith(`.${zone}`)) return false;
  }
  return true;
}

/**
 * Percent-encoded path separators (`%2f` and `%5c`, any hex case). Upstream proxies that percent-decode before
 * routing treat them as separators, letting payloads like `..%2f..%2fadmin` escape a row's path prefix. A row's path
 * prefix never holds one; a route's path holds one only as the profile ARN's `%2F` of bedrockEncodedArnPath.
 */
export const ENCODED_SEPARATOR = /%(?:2f|5c)/i;

/**
 * `validRoutePathPrefix`: starts and ends with '/', does not start with "//", holds no '?', '#', '\\', or encoded
 * path separator (`%2f` / `%5c`), and passes the vendor routes' path rule (`validRawPath`: no byte at or below 0x20,
 * no 0x7f).
 */
export function validRoutePathPrefix(prefix: string): boolean {
  if (!prefix.startsWith("/") || !prefix.endsWith("/") || prefix.startsWith("//") || /[?#\\]/.test(prefix) || ENCODED_SEPARATOR.test(prefix)) return false;
  const bytes = new TextEncoder().encode(prefix);
  return bytes.every((b) => b > 0x20 && b !== 0x7f);
}

/** Where egress sends an endpoint's requests: the row's host (443 implied) and path prefix. */
export interface EndpointRouteTarget {
  readonly host: string;
  readonly pathPrefix: string;
}

/**
 * The row target of an endpoint's base URL, or null when egress could not carry it: an `https` URL with no userinfo,
 * no port or port 443, no query or fragment, whose host and path pass the row rules. The URL is read as `routeUrl`
 * reads it (WHATWG, so the host is the one the route's URL names), and its path is the prefix, ending in '/'.
 */
export function endpointRouteTarget(baseUrl: string, deny: readonly string[] = ENTRY_ROUTE_DENY_SUFFIXES): EndpointRouteTarget | null {
  let url: URL;
  try {
    url = new URL(baseUrl);
  } catch {
    return null;
  }
  // WHATWG drops the scheme's default port, so `:443` reads as no port.
  if (url.protocol !== "https:" || url.port !== "" || url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") return null;
  const pathPrefix = url.pathname.endsWith("/") ? url.pathname : `${url.pathname}/`;
  if (!validRouteHost(url.hostname, deny) || !validRoutePathPrefix(pathPrefix)) return null;
  return { host: url.hostname, pathPrefix };
}

