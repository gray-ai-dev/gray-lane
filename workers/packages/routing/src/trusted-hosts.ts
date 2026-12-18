/**
 * Canonical trusted-host allowlist vocabulary and pure validation/intersection rules (OD-299, 2026-12-17).
 *
 * Kept dependency-free and browser-safe so `@gray/routing`, `workers/gateway`, `workers/console`, and `frontend`
 * share one canonical host-ID list without duplicating enums or pulling package-local dependencies into frontend builds.
 */

/**
 * Canonical verified trusted host IDs that a caller may name in `trusted_hosts: [...]`:
 * - `official`: model vendors' official APIs reached through attested confidential relays (`route.auth === "lane_relay"`).
 * - `aws-bedrock`: AWS Bedrock endpoints reached from Gray's confidential VM whose Model Invocation Logging and
 *   inference-profile checks are passing and fresh (`bedrockHost` + `eligibleAt`, OD-208).
 */
export const TRUSTED_HOST_IDS = ["official", "aws-bedrock"] as const;
export type TrustedHostId = (typeof TRUSTED_HOST_IDS)[number];

/** Wire representation of the `trusted_hosts` routing preference member. */
export type TrustedHostsPreference = boolean | readonly TrustedHostId[];

const TRUSTED_HOST_SET: ReadonlySet<string> = new Set(TRUSTED_HOST_IDS);
const VALID_TRUSTED_HOSTS_TEXT = TRUSTED_HOST_IDS.map((id) => `\`${id}\``).join(", ");

/** Refusal sentence when storing a `trusted_hosts` array default is gated off while older lane entries still run. */
export const TRUSTED_HOSTS_ARRAY_STORED_DEFAULT_PENDING =
  "Saving a specific `trusted_hosts` list as a key or workspace default is not enabled yet. Use `trusted_hosts: true` for stored defaults.";

/** Whether `value` is one of the canonical trusted host IDs (`TRUSTED_HOST_IDS`). */
export function isTrustedHostId(value: unknown): value is TrustedHostId {
  return typeof value === "string" && TRUSTED_HOST_SET.has(value);
}

/** Result of parsing a `trusted_hosts` array allowlist. */
export type TrustedHostsArrayParse =
  | { readonly ok: true; readonly hosts: readonly TrustedHostId[] }
  | { readonly ok: false; readonly message: string };

/**
 * Validates a `trusted_hosts` array: must be non-empty, contain only canonical trusted host ID strings,
 * and contain no duplicates. Returns the allowed host IDs in canonical `TRUSTED_HOST_IDS` order.
 */
export function parseTrustedHostsArray(value: readonly unknown[]): TrustedHostsArrayParse {
  if (value.length === 0) {
    return {
      ok: false,
      message: `\`trusted_hosts\` array must not be empty. Valid trusted hosts: ${VALID_TRUSTED_HOSTS_TEXT}.`,
    };
  }
  const seen = new Set<TrustedHostId>();
  for (const item of value) {
    if (typeof item !== "string") {
      return {
        ok: false,
        message: `\`trusted_hosts\` array must contain only host ID strings. Valid trusted hosts: ${VALID_TRUSTED_HOSTS_TEXT}.`,
      };
    }
    if (!isTrustedHostId(item)) {
      return {
        ok: false,
        message: `\`trusted_hosts\` contains unknown host ID ${JSON.stringify(item)}. Valid trusted hosts: ${VALID_TRUSTED_HOSTS_TEXT}.`,
      };
    }
    if (seen.has(item)) {
      return {
        ok: false,
        message: `\`trusted_hosts\` contains duplicate host ID ${JSON.stringify(item)}. Valid trusted hosts: ${VALID_TRUSTED_HOSTS_TEXT}.`,
      };
    }
    seen.add(item);
  }
  return { ok: true, hosts: Object.freeze(TRUSTED_HOST_IDS.filter((id) => seen.has(id))) };
}

/**
 * Intersects trusted-host restrictions across layered preference levels (request, key, workspace).
 * `null` represents no trusted-host restriction at that level; any non-null list restricts the result
 * so restrictions only ever narrow (disjoint non-null sets yield `[]`, admitting no host).
 */
export function intersectTrustedHosts(
  levels: readonly (readonly TrustedHostId[] | null)[],
): readonly TrustedHostId[] | null {
  const active = levels.filter((level): level is readonly TrustedHostId[] => level !== null);
  if (active.length === 0) return null;
  return Object.freeze(TRUSTED_HOST_IDS.filter((id) => active.every((list) => list.includes(id))));
}
