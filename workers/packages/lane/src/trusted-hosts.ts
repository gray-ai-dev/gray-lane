/**
 * The trusted-host registry: which upstream hosts a customer may name in a "Trusted hosts" list, by id.
 *
 * Verifying and trusting are two things. Egress verifies the TLS certificate of whatever host it dials; which hosts a
 * customer trusts with their requests is their policy, and this table is the vocabulary of that policy: a host id
 * (`official`, or a specialist host's own id) and the exact host names it stands for.
 *
 * - `official` is the lane's official vendor origins (origin.ts `OFFICIAL_ORIGINS`): each row is one vendor host bound
 *   to the model publishers it is the official API of (`anthropic` on `api.anthropic.com`; `openai` on
 *   `api.openai.com` and `chatgpt.com`; each OpenAI-compatible vendor's host to its catalog prefix, vendors.ts). An
 *   official host serves `official` only for its own publishers' models (`officialFor`): an OpenAI host routed for an
 *   Anthropic model is no official route.
 * - A specialist host (a hosting company's own API) is a row with its own id and no publishers. None ships yet: a
 *   specialist id is added only once a route can reach its host, and the shape below is what it takes.
 *
 * A row names its hosts exactly, never by suffix or wildcard. A `regional` row is the one template: `prefix`, then one
 * region from its closed list, then `suffix` (`bedrock-runtime.` + `us-east-1` + `.amazonaws.com`); a region that is
 * not on the list, or holds a dot, matches nothing.
 *
 * The host of a URL is read through rule A's URL checks (origin.ts `checkUpstreamUrl`: https, no userinfo, port 443 or
 * none, ASCII authority without escapes, no trailing dot, no fragment), so a URL that rule A would not compare as
 * written has no trusted host. The path is not read: it is rule A's, not the host's identity.
 *
 * The published copy is `vendors/trusted-hosts.json` (test/trusted-hosts.test.ts holds this table to it); egress's
 * `trusted_hosts.go` holds its Go copy to the same file, and both run the shared host cases of
 * test/fixtures/trusted-host-cases.json. Pure: no I/O, nothing thrown for any input.
 */
import { checkUpstreamUrl, OFFICIAL_ORIGINS, type OfficialVendor } from "./origin.ts";
import { openAiCompatibleVendor } from "./vendors.ts";

/** The id of the official vendor hosts. */
export const OFFICIAL_HOST_ID = "official";

/** How a row names its hosts: one exact host, or a prefix, a region of a closed list, and a suffix. */
export type TrustedHostMatch =
  | { readonly kind: "exact"; readonly host: string }
  | { readonly kind: "regional"; readonly prefix: string; readonly suffix: string; readonly regions: readonly string[] };

/** One row of the registry. */
export interface TrustedHostRow {
  /** `official`, or a specialist host's id (lower case). Several rows may share one id. */
  readonly id: string;
  readonly match: TrustedHostMatch;
  /** For an `official` row, the model publishers (Gray model ID prefixes) the host is the official API of; else empty. */
  readonly publishers: readonly string[];
}

/** What a host is in the registry. */
export interface TrustedHost {
  readonly hostId: string;
  /** Whether the host is an official vendor host (`hostId` is `official`). */
  readonly official: boolean;
  /** The host name as compared: lower case, no port. */
  readonly host: string;
  /** The publishers an official host serves; empty for a specialist. */
  readonly publishers: readonly string[];
}

/** The publisher of the first three vendors; an OpenAI-compatible vendor's is its catalog prefix without the slash. */
const FIRST_VENDOR_PUBLISHERS: Readonly<Record<string, string>> = Object.freeze({ anthropic: "anthropic", openai: "openai", chatgpt: "openai" });

function publisherOfVendor(vendor: OfficialVendor): string {
  if (Object.hasOwn(FIRST_VENDOR_PUBLISHERS, vendor)) return FIRST_VENDOR_PUBLISHERS[vendor]!;
  const row = openAiCompatibleVendor(vendor);
  // OfficialVendor is the first three and the table's ids, so the row is there; the table's tests hold catalogPrefix to `<name>/`.
  return row === undefined ? vendor : row.catalogPrefix.slice(0, -1);
}

/** The registry, in order: the official hosts in origin.ts's order. */
export const TRUSTED_HOST_REGISTRY: readonly TrustedHostRow[] = Object.freeze(
  OFFICIAL_ORIGINS.map((o) =>
    Object.freeze({ id: OFFICIAL_HOST_ID, match: Object.freeze({ kind: "exact" as const, host: o.host }), publishers: Object.freeze([publisherOfVendor(o.vendor)]) }),
  ),
);

function matches(match: TrustedHostMatch, host: string): boolean {
  if (match.kind === "exact") return host === match.host;
  return match.regions.some((region) => host === `${match.prefix}${region}${match.suffix}`);
}

/**
 * The registry row of a host name, compared exactly as given (lower case is the caller's: a URL's parsed host is), or
 * null. Egress's `trustedHostIn` is its twin; both run the shared host cases.
 */
export function trustedHostByName(host: string, registry: readonly TrustedHostRow[] = TRUSTED_HOST_REGISTRY): TrustedHost | null {
  if (typeof host !== "string" || host.length === 0) return null;
  for (const row of registry) {
    if (matches(row.match, host)) return { hostId: row.id, official: row.id === OFFICIAL_HOST_ID, host, publishers: row.publishers };
  }
  return null;
}

/** The trusted host `url` reaches, or null: a URL rule A refuses to compare, or a host on no row. */
export function trustedHostOf(url: string, registry: readonly TrustedHostRow[] = TRUSTED_HOST_REGISTRY): TrustedHost | null {
  const checked = checkUpstreamUrl(url);
  if (!checked.ok) return null;
  return trustedHostByName(checked.parsed.hostname, registry);
}

/** Whether `url` reaches an official host of `publisher` (a Gray model ID prefix, `anthropic` of `anthropic/claude-…`). */
export function officialFor(publisher: string, url: string, registry: readonly TrustedHostRow[] = TRUSTED_HOST_REGISTRY): boolean {
  if (typeof publisher !== "string" || publisher.length === 0) return false;
  const host = trustedHostOf(url, registry);
  return host !== null && host.official && host.publishers.includes(publisher);
}

/** The publisher of a Gray model ID: the part before its first `/` (`anthropic/claude-sonnet-5` -> `anthropic`), or null. */
export function modelPublisher(model: string): string | null {
  if (typeof model !== "string") return null;
  const slash = model.indexOf("/");
  return slash <= 0 || slash === model.length - 1 ? null : model.slice(0, slash);
}
