/**
 * Customer-stated routing preferences for one request (crates/gray-gateway/src/routing.rs), held to the
 * conformance fixtures of area `routing-preferences`.
 *
 * A preference may only narrow or reorder the candidates a request was already eligible for. It never
 * relaxes exact-model matching, verification, admitted quotes, regional policy, trust inspection or the
 * reservation ceiling: those are decided before a preference is consulted, and a preference that empties
 * the candidate set is reported as such rather than served by something the customer did not ask for.
 *
 * The field names follow the `provider` object that OpenRouter and the Vercel AI Gateway already expose
 * (`order`, `only`, `ignore`, `allow_fallbacks`, `sort`), so a client that speaks either of those needs no
 * new vocabulary.
 *
 * Here: how a request states one (`Preference.read`: its body's `provider`, or the preference members of the
 * `x-gray-routing` header; `takeRequestRouting` takes both, with the request's routing parameters) and a key or
 * workspace stores one (`parseDefault`; a key's by `parseKeyDefault`, without the mode r20 let it state), read exactly as routing.rs reads
 * `Preference` (see `statedOf`); how the
 * levels layer (`layered`) and what the layered preference decides (`admits`, `position`, `selected`,
 * `affinityAllowed`, `optsIn`, `allowsOtherOperators`, `withinMaxPrice`); and the cache key a session of
 * kind `cache` is made of (`affinityKey`; session.ts). Since r17 a `sort` orders and admits nothing. The
 * route references themselves (`provider_ref`, `supplier_ref`, `registered_refs`) are @gray/snapshot's. Where
 * the gateway applies a preference (inference.rs `layered_over`, `retain_admitted`, `within_max_price`) is
 * workers/gateway's.
 *
 * Pure code: no I/O.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { type Json, type JsonObject, get, isArray, isObject, parseStrict, toJsonString } from "@gray/json";
import { type CanonicalRequest, anthropicCache, promptBlocks } from "@gray/protocol";
import { MODE_TWICE, readRoutingMembers } from "./params.ts";
import { DEFAULT_PRICE_OVERFLOW_MULTIPLE } from "./price-band.ts";
import {
  TRUSTED_HOST_IDS,
  TRUSTED_HOSTS_ARRAY_STORED_DEFAULT_PENDING,
  intersectTrustedHosts,
  parseTrustedHostsArray,
  type TrustedHostId,
} from "./trusted-hosts.ts";
import { AFFINITY_MODES, REQUESTED_SORTS, isNitroRouteTier, isPriorityRouteTier, type AffinityMode, type RequestedSort, type RoutingRequest } from "./utility-types.ts";

export { AFFINITY_MODES, REQUESTED_SORTS, type AffinityMode, type RequestedSort };
const SORTS: readonly RequestedSort[] = REQUESTED_SORTS;

/**
 * Whether a relay serving the request on the confidential lane may change it (`RelayChangesMode`,
 * docs/relay-request-changes.md): `allow` lets a relay change the request outside the kept limits, each change
 * recorded in the receipt; `exclude` serves it only as Gray states it, since the lane registers it so that egress
 * refuses any change of the relay's own. No route outside the lane reads it.
 */
export type RelayChangesMode = "allow" | "exclude";
const RELAY_CHANGES_MODES: readonly RelayChangesMode[] = ["allow", "exclude"];

/**
 * Runtime tier opt-in level on a request's preference:
 * - `"none"`: ordinary request; tiered routes require explicit 64-hex `provider_ref` opt-in.
 * - `"priority"`: `service_tier: "priority"`; admits `"fast"` and `"priority"` route tiers.
 * - `"nitro"`: `:nitro` model suffix; admits `"fast"` and `"priority"` route tiers.
 */
export type TierOptIn = "none" | "priority" | "nitro";

/**
 * Published route descriptor passed to `Preference.layered`:
 * - `[provider, supplier]`: standard untiered route.
 * - `[provider, supplier, true, tier]`: tiered route (slot 2 stays `true` for older gateway readers; slot 3 names the tier).
 * - `[provider, supplier, tier]` / `[provider, supplier, boolean]`: compact forms supported for callers and tests.
 */
export type PublishedRouteEntry = readonly [provider: string, supplier: string, tiered?: string | boolean, tier?: string | null];

/**
 * Whether routing may fail over across a wide price spread (`PriceOverflowMode`, OD-270, 2026-12-16):
 * - `capped` (the default when omitted and no explicit price cap or provider selection is stated): keeps
 *   candidate routes within `DEFAULT_PRICE_OVERFLOW_MULTIPLE` (1.5×) of the cheapest eligible route's workload cost.
 * - `allow`: opts into higher-priced backup routes (for example official direct endpoints when a low-price relay is busy),
 *   billed at the served route's rate.
 */
export type PriceOverflowMode = "capped" | "allow";
const PRICE_OVERFLOW_MODES: readonly PriceOverflowMode[] = ["capped", "allow"];
export { DEFAULT_PRICE_OVERFLOW_MULTIPLE };

/**
 * Per-million-token ceilings in micro-USD (`MaxPrice`), compared against the customer rate a route would
 * actually be billed at; null where the level states none.
 */
export interface MaxPrice {
  readonly input: bigint | null;
  readonly output: bigint | null;
}

/**
 * The request header that carries a request's routing beside the body (`x-gray-routing`): one JSON object whose members
 * are its preference's (PREFERENCE_FIELDS) and its routing parameters (params.ts; both read by `takeRequestRouting`).
 */
export const ROUTING_HEADER = "x-gray-routing";
/** The most bytes `ROUTING_HEADER` may hold (8 KiB); a visible ASCII text is a byte a character. */
export const ROUTING_HEADER_MAX_BYTES = 8192;

/**
 * The earlier header of the routing parameters alone, read as a deprecated alias of ROUTING_HEADER's routing members
 * (`takeRequestRouting`) so Gray Client installs that predate the one header keep their mode, `require` and
 * `max_price_multiple` while they update. It is read under its own rules as before the one header: visible ASCII, at
 * most ROUTING_PARAMS_HEADER_MAX_BYTES, one strict JSON object, every member a routing parameter (a preference member
 * in it is refused). Its presence states routing parameters, as a body's `routing` does.
 *
 * Remove it, its CORS entry (gateway cors.ts) and its tests once Gray Client installs have moved to ROUTING_HEADER,
 * counted from request records: no request on either entry has stated its routing parameters in this header for 14 days
 * in a row. No record names the header yet (the lane writes no `request_headers` details, and the routing record says
 * where a mode came from, not which header carried it), so the count starts with a routing record member for it. Not
 * before 2027-02-01: the Gray Client build that sends ROUTING_HEADER ships only after this reader is live on every
 * entry, and installs update by hand, so they need several weeks, the year-end holidays among them.
 */
const ROUTING_PARAMS_HEADER = "x-gray-routing-params";
const ROUTING_PARAMS_HEADER_MAX_BYTES = 4096;

/** What a preference is read from: a request's headers, by name (`Headers.get`). */
export interface HeaderSource {
  get(name: string): string | null;
}

/** Bounds the work one request can ask of selection (routing.rs `MAX_REFS`, `REF_LEN`). */
const MAX_REFS = 32;
const REF_LEN = 64;
const U64_MAX = 0xffff_ffff_ffff_ffffn;

/**
 * The public name of a route whose supplier sells under its own name, as a customer selects it (routing.rs
 * `RouteTag`): `handle[/quantization][/region][/tier]`. A route with a `tier` is opt-in (`Preference.optsIn`).
 */
export interface RouteTag {
  readonly handle: string;
  readonly quantization: string | null;
  readonly region: string | null;
  readonly tier: string | null;
}

/** The handle no supplier holds: a pattern naming it is refused (`RESERVED_HANDLE`). */
const RESERVED_HANDLE = "preset";
/** Buyer refusal when a routing preference or model selector names a provider handle or route tag (owner, 2026-12-22). */
export const HANDLE_ROUTING_REFUSED =
  "Routing accepts only 64-character hex provider or supplier references from GET /api/v1/catalog, in order, only and ignore or after @ in a model name. Handles and route tags are refused because providers on Gray are anonymous.";
const HANDLE = /^[a-z0-9][a-z0-9-]{1,31}$/;
const SEGMENT = /^[a-z0-9][a-z0-9.-]{0,31}$/;
const REF = new RegExp(`^[0-9A-Fa-f]{${REF_LEN}}$`);

/**
 * Whether `text` has the form of a route's or a supplier's reference (REF_LEN hex digits, either case), as a list entry
 * and the `@` suffix of a model string accept it. An uppercase one has the form but names nothing registered.
 */
export function isRoutingRef(text: string): boolean {
  return REF.test(text);
}

/** A tag pattern (`TagPattern`): a handle and up to three segments. */
interface TagPattern {
  readonly handle: string;
  readonly segments: readonly string[];
}

/** The pattern `text` states (`TagPattern::parse`); null when it is none, or names the reserved handle. */
export function parseTagPattern(text: string): TagPattern | null {
  const [handle, ...segments] = text.split("/");
  if (handle === undefined || !HANDLE.test(handle) || handle === RESERVED_HANDLE) return null;
  if (segments.length > 3 || !segments.every((segment) => SEGMENT.test(segment))) return null;
  return { handle, segments };
}

/** The reference a pattern that names no route stands for (`tag_sentinel`): hex SHA-256 of `gray.tag.v1:` and the pattern. */
export function tagSentinel(pattern: string): string {
  return bytesToHex(sha256(new TextEncoder().encode(`gray.tag.v1:${pattern}`)));
}

/**
 * What a request's patterns are resolved against (`Tags`): the tagged routes of the model it asks for, each by
 * its `provider_ref`, and the registered handles with their supplier's workspace.
 */
export interface Tags {
  readonly routes: readonly (readonly [provider: string, tag: RouteTag])[];
  readonly handles: Readonly<Record<string, string>>;
}

/**
 * Writes what `entry` names into `out` (`Tags::resolve`). A 64-hex reference stays. A pattern, a bare handle included,
 * becomes the references of the tagged routes it matches, in its place, or its sentinel when it matches none: each
 * `known` to this request. Never the supplier's reference, which would also name its untagged routes: a lane relay's
 * route is never tagged, so it is never selected by a name (owner, 2026-11-20). A pattern whose handle is not registered becomes
 * its sentinel and is not known. `opted` (a selection's) takes the routes the entry opts in to: the reference
 * itself, and the matched routes whose tier the pattern names.
 */
function resolveEntry(_tags: Tags, entry: string, out: string[], _known: string[], opted: string[] | null): void {
  if (REF.test(entry)) {
    opted?.push(entry);
    out.push(entry);
    return;
  }
  // Providers on Gray are anonymous (owner, 2026-12-22): never resolve handle/tag patterns against handles or route tags.
  out.push(tagSentinel(entry));
}

/** What layering keeps of a request's resolved patterns (`known`, `opted`, `resolved`). */
interface Resolution {
  readonly known: readonly string[];
  readonly opted: readonly string[];
  readonly resolved: boolean;
}
const UNRESOLVED: Resolution = { known: [], opted: [], resolved: false };

/** The fields of `Preference` serde reads: the preference's members of `ROUTING_HEADER`, none a routing parameter's name. */
export const PREFERENCE_FIELDS = ["order", "only", "ignore", "allow_fallbacks", "sort", "max_price", "affinity", "relay_changes", "trusted_hosts", "verifiable", "price_overflow", "confidential"] as const;
export type PreferenceField = (typeof PREFERENCE_FIELDS)[number];

/**
 * Rollout state of each `PREFERENCE_FIELDS` member for persisted routing defaults (`control_routing_defaults`,
 * stored by `gray-console` and read fail-closed by every deployed Workers gateway and TEE lane entry):
 *
 * - `"live"`: every deployed production and staging TEE lane entry already ships the parser for this field,
 *   so `gray-console` may persist it in `control_routing_defaults` (`PUT /api/v1/keys/{id}/routing`,
 *   `PUT /api/v1/preferences/routing`).
 * - `"entry_pending"`: `@gray/routing` parses this field (for per-request headers/bodies and for building
 *   and testing the next lane entry image), but at least one deployed TEE lane entry predates it. `gray-console`
 *   refuses persisting it in `control_routing_defaults` (400 `routing_invalid`) until the lane entry release
 *   carrying the parser has rolled out to staging and production, after which a follow-up PR flips it to `"live"`.
 *
 * The mapped type makes adding a member to `PREFERENCE_FIELDS` without classifying its lane-entry rollout state
 * a compile-time error. Entries-before-console ordering rule (2026-12-16, after R14 entries returned 503
 * `routing_default_invalid` on `price_overflow` stored before R15 rolled out):
 *   1. PR 1 (entries first): add the field to `PREFERENCE_FIELDS` with `"entry_pending"` here; entries and the
 *      Workers gateway parse it, while `gray-console` refuses storing it in `control_routing_defaults`.
 *   2. Roll out the TEE lane entry release carrying PR 1 to staging and production.
 *   3. PR 2 (console writer): flip the field to `"live"` here, update the deployed-entry release pin in
 *      `workers/packages/routing/test/routing-default-lane-contract.test.ts`, and enable any console UI controls.
 */
export type StoredDefaultFieldRollout = "live" | "entry_pending";

export const STORED_DEFAULT_FIELD_ROLLOUT: { readonly [K in PreferenceField]: StoredDefaultFieldRollout } = Object.freeze({
  order: "live",
  only: "live",
  ignore: "live",
  allow_fallbacks: "live",
  sort: "live",
  max_price: "live",
  affinity: "live",
  relay_changes: "live",
  trusted_hosts: "live",
  verifiable: "live",
  price_overflow: "live",
  confidential: "entry_pending",
});

/** Subset of `PREFERENCE_FIELDS` already live on every deployed TEE lane entry and storable by `gray-console`. */
export const LANE_LIVE_ROUTING_DEFAULT_FIELDS: readonly PreferenceField[] = Object.freeze(
  PREFERENCE_FIELDS.filter((field) => STORED_DEFAULT_FIELD_ROLLOUT[field] === "live"),
);

/**
 * Rollout state of persisted routing-default value shapes whose field name is already `"live"` on deployed
 * TEE lane entries, but whose new value shape requires a newer entry release before `gray-console` may persist it
 * in `control_routing_defaults`:
 *
 * - `trusted_hosts_array`: `trusted_hosts: ["official" | "aws-bedrock", ...]` (OD-299, 2026-12-17). Older entries
 *   (R15/R16) only accepted boolean `trusted_hosts` and failed closed with 503 `routing_default_invalid` on an array.
 *   Every published entry release now parses arrays (R17+; the console switch that gated the write ran 24 h clean and
 *   was removed, ruled 2026-12-20), so the shape is `"live"` and `gray-console` stores arrays.
 */
export type StoredDefaultShape = "trusted_hosts_array";

export const STORED_DEFAULT_SHAPE_ROLLOUT: { readonly [K in StoredDefaultShape]: StoredDefaultFieldRollout } = Object.freeze({
  trusted_hosts_array: "live",
});

/**
 * The member that keeps a request to trusted hosts, and its earlier name (phase 1 of the rename, 2026-12-15). Both read
 * as one boolean (`Preference.verifiable`, the internal name, which every reader and the conformance snapshots keep in
 * phase 1). A preference may state either; stating both, whatever they say, is refused (`TRUST_TWICE`) the way `mode`
 * beside `preset` is (params.ts `MODE_TWICE`): the two could disagree, and no order between them is documented. The
 * earlier name stays readable until every shipped Gray Client and every stored default has moved to the new one.
 */
export const TRUSTED_HOSTS = "trusted_hosts";
export const TRUSTED_HOSTS_EARLIER = "verifiable";

/**
 * The refusal of a request whose preference states `trusted_hosts` and `verifiable`, its earlier name, together:
 * `routing_ambiguous` (`takeRequestRouting`), not `routing_invalid`. A stored default stating both is unreadable
 * (`routing_default_invalid`), as any default this version cannot read is.
 */
export const TRUST_TWICE = "The routing preference states both `trusted_hosts` and `verifiable`, its earlier name. Send `trusted_hosts` alone.";

/**
 * Refusal sentence when a stored routing default enables both `confidential: true` and `trusted_hosts` / `verifiable`
 * (2026-12-29): confidential GPU routes are hardware-attested direct endpoints, not trusted-host relays or Bedrock
 * endpoints, so the two cannot be combined.
 */
export const CONFIDENTIAL_AND_TRUSTED_HOSTS_CONFLICT =
  "Cannot enable both `confidential` and `trusted_hosts` (or `verifiable`) in the same routing default. Choose one or the other.";

/** Whether `value` states the member under both of its names (`TRUST_TWICE`). */
function statesTrustTwice(value: Json): boolean {
  return isObject(value) && Object.hasOwn(value, TRUSTED_HOSTS) && Object.hasOwn(value, TRUSTED_HOSTS_EARLIER);
}

/** A preference as one level stated it, before `validated`. */
interface Stated {
  readonly order: readonly string[];
  readonly only: readonly string[];
  readonly ignore: readonly string[];
  readonly allowFallbacks: boolean;
  readonly sort: RequestedSort | null;
  readonly maxPrice: MaxPrice | null;
  readonly affinity: AffinityMode;
  readonly relayChanges: RelayChangesMode;
  readonly verifiable: boolean;
  readonly trustedHosts: readonly TrustedHostId[] | null;
  readonly priceOverflow: PriceOverflowMode | null;
  readonly confidential: boolean;
}

/** serde refused the value: carries an optional human-readable reason (null uses the catalog's sentence). */
class Refused extends Error {
  readonly reason: string | null;
  constructor(reason: string | null = null) {
    super(reason ?? "refused");
    this.name = "Refused";
    this.reason = reason;
  }
}

function refuse(reason: string | null = null): never {
  throw new Refused(reason);
}

/** `Vec<String>`: a sequence of strings. */
function strings(value: Json): string[] {
  if (!isArray(value)) refuse();
  return value.map((item) => (typeof item === "string" ? item : refuse()));
}

/**
 * A ceiling (routing.rs `ceiling`): a whole number of micro-USD. serde_json reads a float as no integer at all
 * (`1.0`, `0.0`, `1e3`, `1e-400` after underflow, one past u64), nor a negative one, and has no negative-zero
 * integer: it reads `-0` as the float `-0.0` (as it reads `-0.0`, `-0e5` and `-1e-400`, which underflows to it;
 * @gray/json `serdeNumber`), which is the number 0 and is taken as 0 (product lead, 2026-10-23, release 4
 * decision 11).
 */
function ceiling(value: Json): bigint {
  if (typeof value === "number" && Object.is(value, -0)) return 0n;
  if (typeof value !== "bigint" || value < 0n || value > U64_MAX) refuse();
  return value;
}

/** `Option<u64>` read by `ceiling`: null is None. */
function optionalCeiling(value: Json): bigint | null {
  return value === null ? null : ceiling(value);
}

/**
 * A `sort`, accepted and ignored since r17 whatever its value or type, in a request and in a stored default alike
 * (routing.rs `ignored_sort`): one of the four as serde reads a `RequestedSort` (its name, or a map of that one key to
 * null) for the request log, anything else null.
 */
function ignoredSort(value: Json): RequestedSort | null {
  try {
    return unitVariant(value, SORTS);
  } catch (error) {
    if (error instanceof Refused) return null;
    throw error;
  }
}

/**
 * A unit variant of a `snake_case` enum, as serde_json reads an enum: the variant's name as a string, or a
 * map of exactly that one key whose value is the unit (null).
 */
function unitVariant<T extends string>(value: Json, variants: readonly T[]): T {
  let name: string;
  if (typeof value === "string") {
    name = value;
  } else if (isObject(value)) {
    const keys = Object.keys(value);
    if (keys.length !== 1) refuse();
    name = keys[0]!;
    if (get(value, name) !== null) refuse();
  } else {
    refuse();
  }
  return variants.find((variant) => variant === name) ?? refuse();
}

/**
 * `MaxPrice` (`deny_unknown_fields`, both fields `#[serde(default)]`): an object of its two fields, missing
 * ones left unset. An object only (routing.rs `FromObject`): serde's derived struct also reads a sequence
 * stating the fields in order, which the contract never states (release 4 decision 8).
 */
function maxPriceOf(value: Json): MaxPrice {
  if (!isObject(value)) refuse();
  let input: bigint | null = null;
  let output: bigint | null = null;
  for (const key of Object.keys(value)) {
    const member = get(value, key)!;
    if (key === "input_microusd_per_million") input = optionalCeiling(member);
    else if (key === "output_microusd_per_million") output = optionalCeiling(member);
    else refuse();
  }
  return { input, output };
}

/**
 * `Preference` as routing.rs reads it from a value (`serde_json::from_value`): an object of its fields with
 * `deny_unknown_fields`, every field `#[serde(default)]` (`allow_fallbacks` true). `narrowed_by`, `requested`
 * and `own_only` are `#[serde(skip)]`: naming one is an unknown field. An object only (routing.rs
 * `FromObject`; product lead, 2026-10-23, release 4 decision 8): serde's derived struct also reads a sequence
 * stating the fields in their declaration order, so `[]` read as no preference and `[["<ref>"]]` as an order,
 * and every sequence is refused instead (`take-provider-array-*`, `default-array-order`).
 */
function statedOf(value: Json): Stated {
  let order: string[] = [];
  let only: string[] = [];
  let ignore: string[] = [];
  let allowFallbacks = true;
  let sort: RequestedSort | null = null;
  let maxPrice: MaxPrice | null = null;
  let affinity: AffinityMode = "auto";
  let relayChanges: RelayChangesMode = "allow";
  let verifiable = false;
  let trustedHosts: readonly TrustedHostId[] | null = null;
  let priceOverflow: PriceOverflowMode | null = null;
  let confidential = false;
  const read = (field: (typeof PREFERENCE_FIELDS)[number], member: Json) => {
    switch (field) {
      case "order":
        order = strings(member);
        break;
      case "only":
        only = strings(member);
        break;
      case "ignore":
        ignore = strings(member);
        break;
      case "allow_fallbacks":
        if (typeof member !== "boolean") refuse();
        allowFallbacks = member;
        break;
      case "sort":
        sort = ignoredSort(member);
        break;
      case "max_price":
        maxPrice = member === null ? null : maxPriceOf(member);
        break;
      case "affinity":
        affinity = unitVariant(member, AFFINITY_MODES);
        break;
      case "relay_changes":
        relayChanges = unitVariant(member, RELAY_CHANGES_MODES);
        break;
      case "trusted_hosts":
        if (typeof member === "boolean") {
          verifiable = member;
          trustedHosts = member ? TRUSTED_HOST_IDS : null;
        } else if (isArray(member)) {
          const parsed = parseTrustedHostsArray(member);
          if (!parsed.ok) refuse(parsed.message);
          verifiable = true;
          trustedHosts = parsed.hosts;
        } else {
          refuse();
        }
        break;
      case "verifiable":
        if (typeof member !== "boolean") refuse();
        verifiable = member;
        trustedHosts = member ? TRUSTED_HOST_IDS : null;
        break;
      case "price_overflow":
        priceOverflow = unitVariant(member, PRICE_OVERFLOW_MODES);
        break;
      case "confidential":
        if (typeof member !== "boolean") refuse();
        confidential = member;
        break;
    }
  };
  if (!isObject(value)) refuse();
  // Checked before any member is read, so the refusal does not depend on the members' order or values.
  if (statesTrustTwice(value)) refuse();
  for (const key of Object.keys(value)) {
    const field = PREFERENCE_FIELDS.find((f) => f === key) ?? refuse();
    read(field, get(value, key)!);
  }
  return { order, only, ignore, allowFallbacks, sort, maxPrice, affinity, relayChanges, verifiable, trustedHosts, priceOverflow, confidential };
}

/**
 * `Preference::validated`: at most MAX_REFS entries in each list, each a reference of REF_LEN ASCII hex digits
 * (either case: a reference is compared as written, so an uppercase one names nothing registered) or a tag
 * pattern (`parseTagPattern`), and a `max_price` stating at least one ceiling.
 */
function validated(stated: Stated): Stated {
  const lists = [stated.order, stated.only, stated.ignore];
  if (lists.some((list) => list.length > MAX_REFS)) refuse();
  // Rust's `len()` counts bytes; a string of REF_LEN ASCII hex digits is REF_LEN bytes, and nothing else is.
  if (lists.some((list) => list.some((value) => !REF.test(value) && parseTagPattern(value) === null))) refuse();
  if (stated.maxPrice !== null && stated.maxPrice.input === null && stated.maxPrice.output === null) refuse();
  return stated;
}

/** The tighter of two optional ceilings; a level that states none does not loosen one that does (`narrowest`). */
function narrowest(a: bigint | null, b: bigint | null): bigint | null {
  if (a !== null && b !== null) return a < b ? a : b;
  return a ?? b;
}

/**
 * One request's routing preference (routing.rs `Preference`), as one level stated it or as `layered`
 * combined the levels.
 */
export class Preference {
  /** Explicit try order. Candidates named here are attempted in this order, ahead of any ranking, and no exploratory probe may displace them. */
  readonly order: readonly string[];
  /** Allow list. Empty means every eligible candidate is allowed. */
  readonly only: readonly string[];
  /** Deny list, applied after `only`. */
  readonly ignore: readonly string[];
  /**
   * `false` keeps the request at one operator: no route of another operator serves it, while a repeat at that
   * operator still follows the retry rules (OpenRouter, whose vocabulary this is: "allow backup providers when
   * the primary is unavailable"; a repeat of the same provider is no backup). With `order` it also keeps the
   * request to the routes the order names (`admits`).
   */
  readonly allowFallbacks: boolean;
  readonly sort: RequestedSort | null;
  readonly maxPrice: MaxPrice | null;
  /** `auto` lets a request that states a cache intent return to the endpoint that last served the same cache prefix; `off` routes it by ranking alone. */
  readonly affinity: AffinityMode;
  /**
   * `allow` lets a relay on the confidential lane change the request outside the kept limits, each change recorded
   * in the receipt; `exclude` serves it only by relays that make no change of their own to it (the lane registers
   * its stack attempts without `relay_changes`). Exclude at any level holds.
   */
  readonly relayChanges: RelayChangesMode;
  /**
   * `true` keeps the request to trusted hosts (`trusted_hosts: true`, `trusted_hosts: [...]`, or `verifiable: true`,
   * its earlier name): routes served at Gray's confidential VM address matching `trustedHosts` (`workers/gateway`
   * `trustedRoute` / `retainAdmitted`). `false` (the default) changes nothing. Any trusted-host restriction at any
   * level holds; host lists intersect across levels so restrictions only ever narrow.
   */
  readonly verifiable: boolean;
  /**
   * Canonical allowed trusted host IDs when `verifiable` is true (`TRUSTED_HOST_IDS` for `trusted_hosts: true`, a
   * non-empty canonical subset for an array allowlist, or `[]` when layered levels state disjoint sets), or `null`
   * when no trusted-host restriction applies (`verifiable` is false).
   */
  readonly trustedHosts: readonly TrustedHostId[] | null;
  /**
   * Explicit price-overflow stance stated at any level (`price_overflow`): `"capped"` enforces the 1.5× cheapest-route
   * guard even if a narrower level omits it or requests `"allow"`; `"allow"` opts into higher-priced backup routes;
   * `null` means omitted at every level (effective default is capped unless an explicit price cap or provider selection is stated).
   */
  readonly priceOverflow: PriceOverflowMode | null;
  /**
   * `true` keeps the request to attested routes (`confidential: true`, or a model name ending in `:confidential`): the
   * endpoints Gray marked `attested_upstream`, whose machines read the text and nobody else does. A lane relay's route
   * is none. At any level it holds, so a request cannot turn off what its key or workspace set.
   */
  readonly confidential: boolean;
  /**
   * Every allow list the levels stated, kept apart rather than merged (`narrowed_by`). A reference is an
   * opaque digest, so no string comparison can tell that an endpoint belongs to a supplier; a candidate knows
   * both of its names, so each list is applied to the candidate instead: it must be named by every one.
   */
  readonly narrowedBy: readonly (readonly string[])[];
  /**
   * The references the request itself named as a selection, once `layered` combined it with the stored
   * defaults; null before layering. Only these are checked when the request is served: a default's names are
   * checked when it is stored, and a stale name in a default is a name no route answers to.
   */
  readonly requested: readonly string[] | null;
  /**
   * How many references the request's own `only` named, once `layered` combined it with the stored defaults
   * (whose allow lists `narrowedBy` keeps apart, leaving the layered `only` empty); null before layering, where
   * the own `only` is `only` itself (`own_only`). What the request log counts as `only` (`ownOnlyLen`).
   */
  private readonly ownOnly: number | null;
  /**
   * What `resolved` keeps (`known`, `opted`, `resolved`): the references this request's patterns resolved to,
   * registered for this request beside the snapshot's; the routes with a tier a selection opts in to (on a level
   * `resolved` did not read, every entry of its `order` and `only` is a reference and opts in itself).
   */
  private readonly resolution: Resolution;
  /**
   * Runtime tier opt-in set by the `:nitro` model suffix (`"nitro"`) or `service_tier: "priority"` (`"priority"`).
   * Runtime request state only (never persisted in `control_routing_defaults`).
   */
  private readonly tierOptIn: TierOptIn;

  private constructor(
    stated: Stated,
    narrowedBy: readonly (readonly string[])[],
    requested: readonly string[] | null,
    ownOnly: number | null = null,
    resolution: Resolution = UNRESOLVED,
    tierOptIn: TierOptIn = "none",
  ) {
    this.order = stated.order;
    this.only = stated.only;
    this.ignore = stated.ignore;
    this.allowFallbacks = stated.allowFallbacks;
    this.sort = stated.sort;
    this.maxPrice = stated.maxPrice;
    this.affinity = stated.affinity;
    this.relayChanges = stated.relayChanges;
    this.verifiable = stated.verifiable;
    this.trustedHosts = stated.trustedHosts;
    this.priceOverflow = stated.priceOverflow;
    this.confidential = stated.confidential;
    this.narrowedBy = narrowedBy;
    this.requested = requested;
    this.ownOnly = ownOnly;
    this.resolution = resolution;
    this.tierOptIn = tierOptIn;
  }

  /** No preference (`Preference::default`). */
  static readonly DEFAULT = new Preference({ order: [], only: [], ignore: [], allowFallbacks: true, sort: null, maxPrice: null, affinity: "auto", relayChanges: "allow", verifiable: false, trustedHosts: null, priceOverflow: null, confidential: false }, [], null);

  /** Internal parser preserving specific refusal reasons (e.g. invalid `trusted_hosts` array entries). */
  static readWithReason(value: Json): { readonly ok: true; readonly preference: Preference } | { readonly ok: false; readonly reason: string | null } {
    try {
      return { ok: true, preference: new Preference(validated(statedOf(value)), [], null) };
    } catch (error) {
      if (error instanceof Refused) return { ok: false, reason: error.reason };
      throw error;
    }
  }

  /**
   * The preference serde reads from `value`, validated; null where the server refuses it (`routing_invalid`). A request
   * states it as its body's `provider` or as the preference members of `ROUTING_HEADER` (`takeRequestRouting`).
   */
  static read(value: Json): Preference | null {
    const read = Preference.readWithReason(value);
    return read.ok ? read.preference : null;
  }

  /** `text` read strictly as a preference (routing.rs `strictly`), validated: a key stated twice at any depth is refused, inside a `sort` (which holds any value) too. */
  private static readText(text: string): Preference | null {
    let value: Json;
    try {
      value = parseStrict(text);
    } catch {
      return null;
    }
    return Preference.read(value);
  }

  /**
   * A stored default, as the scope that set it stated it (`Preference::parse_default`). A default this
   * version cannot parse is an error rather than an absent restriction: an organization that set one on its
   * key or workspace must never have it silently dropped.
   */
  static parseDefault(stored: string): Preference | "routing_default_invalid" {
    return Preference.readText(stored) ?? "routing_default_invalid";
  }

  /**
   * Parses and validates a routing default that `gray-console` is about to persist in `control_routing_defaults`,
   * returning an optional human-readable refusal reason (null falls back to the generic refusal message).
   * Applies the strict parser plus `STORED_DEFAULT_FIELD_ROLLOUT` and `STORED_DEFAULT_SHAPE_ROLLOUT`.
   */
  static checkStorableDefault(
    stored: string,
    rollout: Readonly<Record<PreferenceField, StoredDefaultFieldRollout>> = STORED_DEFAULT_FIELD_ROLLOUT,
    shapeRollout: Readonly<Record<StoredDefaultShape, StoredDefaultFieldRollout>> = STORED_DEFAULT_SHAPE_ROLLOUT,
  ): { readonly ok: true; readonly preference: Preference } | { readonly ok: false; readonly reason: string | null } {
    let value: Json;
    try {
      value = parseStrict(stored);
    } catch {
      return { ok: false, reason: null };
    }
    if (!isObject(value)) return { ok: false, reason: null };
    if (statesTrustTwice(value)) return { ok: false, reason: null };
    for (const key of Object.keys(value)) {
      if (!Object.hasOwn(rollout, key) || rollout[key as PreferenceField] !== "live") {
        return { ok: false, reason: null };
      }
    }
    const read = Preference.readWithReason(value);
    if (!read.ok) return read;
    if (read.preference.statesPattern()) return { ok: false, reason: HANDLE_ROUTING_REFUSED };
    if (Object.hasOwn(value, TRUSTED_HOSTS) && isArray(value[TRUSTED_HOSTS]) && shapeRollout.trusted_hosts_array !== "live") {
      return { ok: false, reason: TRUSTED_HOSTS_ARRAY_STORED_DEFAULT_PENDING };
    }
    if (read.preference.confidential && read.preference.verifiable) {
      return { ok: false, reason: CONFIDENTIAL_AND_TRUSTED_HOSTS_CONFLICT };
    }
    return read;
  }

  /**
   * Parses a routing default that `gray-console` is about to persist in `control_routing_defaults`.
   * Applies the same strict parser as `Preference.parseDefault`, plus the lane-entry rollout allowlists
   * (`STORED_DEFAULT_FIELD_ROLLOUT` and `STORED_DEFAULT_SHAPE_ROLLOUT`): any field or value shape marked
   * `"entry_pending"` is refused until every deployed TEE lane entry understands it, preventing 503
   * `routing_default_invalid` on older entries while keeping entry-side `parseDefault` / `parseKeyDefault`
   * fail-closed on unknown fields.
   */
  static parseStorableDefault(
    stored: string,
    rollout: Readonly<Record<PreferenceField, StoredDefaultFieldRollout>> = STORED_DEFAULT_FIELD_ROLLOUT,
    shapeRollout: Readonly<Record<StoredDefaultShape, StoredDefaultFieldRollout>> = STORED_DEFAULT_SHAPE_ROLLOUT,
  ): Preference | "routing_default_invalid" {
    const checked = Preference.checkStorableDefault(stored, rollout, shapeRollout);
    return checked.ok ? checked.preference : "routing_default_invalid";
  }

  /**
   * An API key's stored default (`PUT /keys/{id}/routing`): read as `parseDefault` reads any stored default, without a
   * top-level member `mode` whatever its value. r20 let a key's default state its routing mode there; r21 took the mode
   * off keys (the product owner, 2026-11-24; docs/utility-routing.md "No mode on a key"), so a default r20 stored, or any
   * other value in the member, never refuses a request. Everything else that makes a default unreadable still does: a
   * key stated twice at any depth (`mode` too: the text is read strictly first), a value that is no object, a member this
   * version does not know (`preset` among them). A workspace's default never held a mode, and `parseDefault` reads it.
   */
  static parseKeyDefault(stored: string): Preference | "routing_default_invalid" {
    let value: Json;
    try {
      value = parseStrict(stored);
    } catch {
      return "routing_default_invalid";
    }
    if (isObject(value) && Object.hasOwn(value, "mode")) {
      const rest: JsonObject = { ...value };
      delete rest.mode;
      value = rest;
    }
    return Preference.read(value) ?? "routing_default_invalid";
  }

  /** Whether a list states a tag pattern (`states_pattern`), which `resolved` turns into references before the levels are layered. */
  statesPattern(): boolean {
    return [this.order, this.only, this.ignore].some((list) => list.some((value) => !REF.test(value)));
  }

  /**
   * This level with every pattern of its lists resolved against `tags` (`Preference::resolved`), so that layering
   * and the filters read references alone. `modelTag`, what follows the `@` of a request's model string (a pattern,
   * or a 64-hex reference that stays as written), is one more allow list on top of every level's.
   */
  resolved(modelTag: string | null, tags: Tags): Preference {
    const known = [...this.resolution.known];
    const opted = [...this.resolution.opted];
    const list = (entries: readonly string[], selects: boolean) => {
      const out: string[] = [];
      for (const entry of entries) resolveEntry(tags, entry, out, known, selects ? opted : null);
      return out;
    };
    const order = list(this.order, true);
    const only = list(this.only, true);
    const ignore = list(this.ignore, false);
    const narrowedBy = modelTag === null ? this.narrowedBy : [...this.narrowedBy, list([modelTag], true)];
    const stated: Stated = { order, only, ignore, allowFallbacks: this.allowFallbacks, sort: this.sort, maxPrice: this.maxPrice, affinity: this.affinity, relayChanges: this.relayChanges, verifiable: this.verifiable, trustedHosts: this.trustedHosts, priceOverflow: this.priceOverflow, confidential: this.confidential };
    return new Preference(stated, narrowedBy, this.requested, this.only.length, { known, opted, resolved: true }, this.tierOptIn);
  }

  /**
   * Sets the runtime tier opt-in for this request: `"nitro"` admits `fast`/`priority`, `"priority"` admits
   * `fast`/`priority`, and `"none"` admits standard untiered routes only (plus explicit 64-hex `provider_ref` opt-in).
   * Runtime request state only; stored defaults never set it.
   */
  withTierOptIn(optIn: TierOptIn): Preference {
    const stated: Stated = {
      order: this.order,
      only: this.only,
      ignore: this.ignore,
      allowFallbacks: this.allowFallbacks,
      sort: this.sort,
      maxPrice: this.maxPrice,
      affinity: this.affinity,
      relayChanges: this.relayChanges,
      verifiable: this.verifiable,
      trustedHosts: this.trustedHosts,
      priceOverflow: this.priceOverflow,
      confidential: this.confidential,
    };
    return new Preference(stated, this.narrowedBy, this.requested, this.ownOnly, this.resolution, optIn);
  }

  /** This level asking for confidential serving, as a model name ending in `:confidential` does. Never the other way. */
  asConfidential(): Preference {
    if (this.confidential) return this;
    return new Preference({ ...this, confidential: true }, this.narrowedBy, this.requested, this.ownOnly, this.resolution, this.tierOptIn);
  }

  /**
   * Whether a route carrying `tier` (null/undefined for standard untiered routes) is admitted by this preference.
   * Standard routes are always admitted. Tiered routes require explicit opt-in via `optsIn(provider)` (64-hex
   * `provider_ref` or legacy tier pattern), `:nitro` (`fast` / `priority` / `turbo`), or `service_tier: "priority"`
   * (`fast` / `priority`).
   */
  admitsTier(provider: string, tier: string | null | undefined): boolean {
    if (tier === null || tier === undefined) return true;
    if (this.optsIn(provider)) return true;
    if (this.tierOptIn === "nitro") return isNitroRouteTier(tier);
    if (this.tierOptIn === "priority") return isPriorityRouteTier(tier);
    return false;
  }

  /**
   * Whether a route with a tier was opted into by direct selection (`opts_in`): a selection of some level names the
   * route by its own 64-hex `provider_ref` (or a legacy pattern holding its tier). Its supplier's reference, a bare
   * handle, `sort`, and stated routing parameters (`routing: { mode: ... }`) do not opt in.
   */
  optsIn(provider: string): boolean {
    return this.resolution.opted.includes(provider);
  }

  /** Whether `named` is registered for this request by a pattern's resolution (`knows`). */
  knows(named: string): boolean {
    return this.resolution.known.includes(named);
  }

  /** Whether a level's patterns were resolved (`resolved_for_model`): the layered preference then holds for the model it was resolved for alone. */
  resolvedForModel(): boolean {
    return this.resolution.resolved;
  }

  /** States nothing (`is_default`). */
  isDefault(): boolean {
    return (
      this.narrowedBy.length === 0 &&
      this.order.length === 0 &&
      this.only.length === 0 &&
      this.ignore.length === 0 &&
      this.allowFallbacks &&
      this.sort === null &&
      this.maxPrice === null &&
      this.affinity === "auto" &&
      this.relayChanges === "allow" &&
      !this.verifiable &&
      this.trustedHosts === null &&
      this.priceOverflow === null &&
      !this.confidential
    );
  }

  /**
   * Layers a request's preference (this) over the defaults its API key and its workspace set, most specific
   * first (`Preference::layered`).
   *
   * A restriction only ever gets tighter: an organization that refused fallbacks, named an allow list,
   * excluded a supplier or set a price ceiling on its key cannot have that widened by a request. Choices that
   * are not restrictions, the try order and the sort, are the caller's, so the most specific one that states
   * anything wins.
   *
   * `published` is every published route as its (route, supplier) references and whether it has a tier (absent:
   * none), which decides whether a name in the order can still order anything once the levels' filters and the
   * tier opt-in rule apply. `registered` is every reference naming
   * a registered endpoint (@gray/snapshot `registeredRefs`), which tells a name the request mistyped from one
   * whose routes left.
   */
  layered(key: Preference | null, workspace: Preference | null, published: readonly PublishedRouteEntry[], registered: ReadonlySet<string>): Preference {
    const requested = [...this.selected()];
    // Whether the order settled below is the request's own, so that a name in it naming no registered
    // endpoint is the caller's to correct.
    const ordersItself = this.order.length > 0;
    const stated = [this, key, workspace].filter((level): level is Preference => level !== null);
    // Every allow list any level states: `only`, and the `order` of a level that refuses fallbacks, since that
    // is what refusing them means (taking the most specific `order` alone would let a request name a provider
    // its key or workspace pin had excluded).
    const narrowedBy = [...stated.map((p) => p.only), ...stated.filter((p) => !p.allowFallbacks).map((p) => p.order), ...stated.flatMap((p) => p.narrowedBy)]
      .filter((list) => list.length > 0)
      .map((list) => [...list]);
    const ignore: string[] = [];
    for (const named of stated.flatMap((p) => p.ignore)) if (!ignore.includes(named)) ignore.push(named);
    const prices = stated.map((p) => p.maxPrice).filter((price): price is MaxPrice => price !== null);
    const maxPrice = prices.length === 0 ? null : prices.reduce((a, b) => ({ input: narrowest(a.input, b.input), output: narrowest(a.output, b.output) }));
    // The most specific order states the preference.
    const order = stated.map((p) => p.order).find((o) => o.length > 0) ?? [];
    // The order is settled below; left empty until then so the filters it is settled against are the
    // levels' lists alone. The levels' own `only` lists are applied through `narrowedBy`, so `only` stays
    // empty: a merged list could not express them.
    const trustedHosts = intersectTrustedHosts(stated.map((p) => p.trustedHosts));
    const base: Stated = {
      order: [],
      only: [],
      ignore,
      allowFallbacks: stated.every((p) => p.allowFallbacks),
      sort: stated.find((p) => p.sort !== null)?.sort ?? null,
      maxPrice,
      affinity: stated.some((p) => p.affinity === "off") ? "off" : "auto",
      relayChanges: stated.some((p) => p.relayChanges === "exclude") ? "exclude" : "allow",
      verifiable: trustedHosts !== null,
      trustedHosts,
      priceOverflow: stated.some((p) => p.priceOverflow === "capped") ? "capped" : stated.some((p) => p.priceOverflow === "allow") ? "allow" : null,
      confidential: stated.some((p) => p.confidential),
    };
    const ownOnly = this.ownOnlyLen();
    const resolution: Resolution = {
      known: stated.flatMap((p) => p.resolution.known),
      opted: stated.flatMap((p) => [...p.resolution.opted, ...(p.resolution.resolved ? [] : [...p.order, ...p.only])]),
      resolved: stated.some((p) => p.resolution.resolved),
    };
    // The request's own: a stored default states no runtime tier opt-in.
    const unsettled = new Preference(base, narrowedBy, requested, ownOnly, resolution, this.tierOptIn);
    // With fallbacks allowed, a name keeps its place only while some route it names survives the filters; a
    // route knows both of its names. A name that names no registered endpoint at all stays when the request
    // wrote it, so the request is refused as `routing_unknown_provider`; one whose routes left the snapshot
    // orders nothing and is dropped, except under a refusal, where the order is the allow list and the stale
    // name must keep confining it. Under a refusal the order is settled against the pins alone (the orders
    // the no-fallback levels stated themselves): a pin decides who may serve, and every other filter leaves a
    // name where it is.
    const pins = stated.filter((p) => !p.allowFallbacks && p.order.length > 0).map((p) => p.order);
    // With fallbacks allowed, a route with a tier is a candidate only if the preference opts in to that tier
    // (`admitsTier`): an order naming a supplier whose only routes carry a tier this request did not opt into
    // (e.g. `turbo` under `service_tier: "priority"`, `batch` under `:nitro`, or `fast` under an ordinary request)
    // orders nothing and is dropped so session affinity stays on.
    const survives = (provider: string, supplier: string, tiered?: string | boolean, tier?: string | null) => {
      if (!unsettled.allowFallbacks) return pins.every((pin) => Preference.names(pin, provider, supplier));
      const tierName = typeof tier === "string" ? tier : typeof tiered === "string" ? tiered : null;
      const tierOk =
        tierName !== null
          ? unsettled.admitsTier(provider, tierName)
          : tiered === true
            ? unsettled.optsIn(provider) || unsettled.tierOptIn !== "none"
            : true;
      return tierOk && unsettled.admits(provider, supplier);
    };
    const settled = order.filter((named) => {
      const routes = published.filter(([provider, supplier]) => provider === named || supplier === named);
      if (routes.length === 0) return (ordersItself && !registered.has(named) && !unsettled.knows(named)) || !unsettled.allowFallbacks;
      return routes.some(([provider, supplier, tiered, tier]) => survives(provider, supplier, tiered, tier));
    });
    return new Preference({ ...base, order: settled }, narrowedBy, requested, ownOnly, resolution, this.tierOptIn);
  }

  /**
   * An explicit customer order always wins over a session (cache affinity before r17): the customer asked for a
   * specific endpoint (`affinity_allowed`). `affinity: "off"` turns the session off too (docs/utility-routing.md
   * "Sessions").
   */
  affinityAllowed(): boolean {
    return this.affinity === "auto" && this.order.length === 0;
  }

  /**
   * Every reference the request named as a selection (`selected`), which is what must name a registered
   * endpoint for the request to be satisfiable at all. On a layered preference that is the request's own
   * `order` and `only` (`requested`), not the stored defaults', which are checked when they are stored.
   */
  selected(): readonly string[] {
    if (this.requested !== null) return this.requested;
    return [...this.order, ...this.only, ...this.narrowedBy.flat()];
  }

  /**
   * How many references the request's own `only` names (`own_only_len`), which is what the request log and the
   * wide event count as `only` (`preference_facts`, `routing_only_len`; product lead, 2026-10-23, release 4
   * decision 10). A layered preference's own `only` is always empty, each level's allow list being in
   * `narrowedBy`; the stored defaults' lists are not the request's and are not counted.
   */
  ownOnlyLen(): number {
    return this.ownOnly ?? this.only.length;
  }

  private static names(list: readonly string[], provider: string, supplier: string): boolean {
    return list.some((v) => v === provider || v === supplier);
  }

  /**
   * Whether a candidate survives the customer's filters (`admits`): not ignored, inside `only`, inside the
   * order while fallbacks are refused, and named by every list in `narrowedBy`.
   */
  admits(provider: string, supplier: string): boolean {
    if (Preference.names(this.ignore, provider, supplier)) return false;
    if (this.only.length > 0 && !Preference.names(this.only, provider, supplier)) return false;
    if (!this.allowFallbacks && this.order.length > 0 && !Preference.names(this.order, provider, supplier)) return false;
    return this.narrowedBy.every((list) => Preference.names(list, provider, supplier));
  }

  /** Position in the explicit order, or null for a candidate the order did not name (`position`): unnamed candidates keep their ranked order behind the named ones. */
  position(provider: string, supplier: string): number | null {
    const at = this.order.findIndex((v) => v === provider || v === supplier);
    return at < 0 ? null : at;
  }

  /** Whether an input and an output rate (micro-USD per million) are within `max_price` (`within_max_price`). */
  withinMaxPrice(input: bigint, output: bigint): boolean {
    const price = this.maxPrice;
    if (price === null) return true;
    return (price.input === null || input <= price.input) && (price.output === null || output <= price.output);
  }

  /** Whether a candidate whose verified trusted host is `hostId` is admitted by this preference's trusted-host policy. */
  admitsTrustedHost(hostId: TrustedHostId): boolean {
    return this.trustedHosts === null || this.trustedHosts.includes(hostId);
  }

  /**
   * Strips every supplier/route-identifying selector (`order`, `only`, `ignore`, `allowFallbacks`, `narrowedBy`,
   * `requested`, `ownOnly`, resolved tag patterns/opt-ins) while keeping non-identifying constraints (`maxPrice`,
   * `verifiable`, `trustedHosts`, `affinity`, `relayChanges`, `sort`, `routingExplicit`). Used on private rate-overlay
   * requests so an enrolled workspace cannot probe which public supplier/provider backs its private pool.
   * `relayChanges`, when given, replaces the request's own (the confidential lane's pool branch forces `exclude`).
   */
  withoutSupplierSelectors(relayChanges?: RelayChangesMode): Preference {
    return new Preference(
      {
        order: [],
        only: [],
        ignore: [],
        allowFallbacks: true,
        sort: this.sort,
        maxPrice: this.maxPrice,
        affinity: this.affinity,
        relayChanges: relayChanges ?? this.relayChanges,
        verifiable: this.verifiable,
        trustedHosts: this.trustedHosts,
        priceOverflow: this.priceOverflow,
        confidential: this.confidential,
      },
      [],
      [],
      0,
      UNRESOLVED,
      this.tierOptIn,
    );
  }

  /** Whether a route of an operator not yet tried may serve this request after an attempt failed: `allow_fallbacks` (`allows_other_operators`). */
  allowsOtherOperators(): boolean {
    return this.allowFallbacks;
  }

  /**
   * Whether the default 1.5× cheapest-route price guard applies to this request (OD-270, 2026-12-16).
   * - Explicit `"allow"` turns the guard off.
   * - Explicit `"capped"` keeps it on (including when a workspace or key explicitly locks `"capped"`).
   * - Omitted (`null`) turns the guard on unless the caller already stated an explicit price ceiling
   *   (`max_price` or `max_price_multiple`) or an explicit provider selection (`order`, `only`, or `model@tag`).
   */
  priceOverflowGuardActive(hasExplicitMaxPriceMultiple = false): boolean {
    if (this.priceOverflow === "allow") return false;
    if (this.priceOverflow === "capped") return true;
    return this.maxPrice === null && !hasExplicitMaxPriceMultiple && this.order.length === 0 && this.only.length === 0 && this.narrowedBy.length === 0;
  }

  /**
   * Whether the OD-270 Option C official-reference cross-protocol anchor may run when the default 1.5× guard
   * excludes every reachable route on the requested API: ONLY when `price_overflow` was omitted at every level
   * (request, key, and workspace). Explicit `"capped"` at any level stays strictly within 1.5× of the cheapest
   * eligible route and never falls through to Option C.
   */
  priceOverflowAllowsOfficialAnchor(): boolean {
    return this.priceOverflow === null;
  }
}

// ---------------------------------------------------------------- a request's routing, from its body and its header

/** The body members that carry a request's preference and its routing parameters (params.ts `ROUTING_MEMBER`). */
const PROVIDER_MEMBER = "provider";
const ROUTING_MEMBER = "routing";
/** The members of `ROUTING_HEADER` that are the preference's; every other one is a routing parameter or refused. */
const PREFERENCE_MEMBERS: ReadonlySet<string> = new Set(PREFERENCE_FIELDS);
const NO_MEMBERS: ReadonlySet<string> = new Set();

/**
 * What `takeRequestRouting` found: the request's own preference (`Preference.DEFAULT`: none), its routing parameters
 * (null: none) and where they were stated; or the 400 to answer, with the message naming the member, or null where the
 * catalog's sentence answers it (a preference's refusal names none).
 */
export type RequestRoutingTaken =
  | { readonly ok: true; readonly preference: Preference; readonly request: RoutingRequest | null; readonly source: "body" | "header" | null }
  | { readonly ok: false; readonly code: "routing_invalid" | "routing_ambiguous"; readonly message: string | null };

/** A refusal of a request's routing, thrown inside `takeRequestRouting` and caught at its edge: what it says (null: the catalog's sentence). */
class RoutingRefused extends Error {
  readonly said: string | null;
  constructor(said: string | null) {
    super(said ?? "routing_invalid");
    this.said = said;
  }
}

function refuseRouting(said: string | null): never {
  throw new RoutingRefused(said);
}

/** The routing parameters among the members of `value` that `skip` does not name (params.ts `readRoutingMembers`). */
function routingRequest(value: Json, skip: ReadonlySet<string>): RoutingRequest {
  const read = readRoutingMembers(value, skip);
  if (!read.ok) refuseRouting(read.message);
  return read.value;
}

/** `HeaderValue::to_str`: visible ASCII and the tab only. */
function visibleAscii(text: string): boolean {
  return /^[\t\x20-\x7e]*$/.test(text);
}

/** What `headerRouting` read of each kind of member: null where the header states none of that kind. */
interface HeaderRouting {
  readonly preference: Preference | null;
  readonly request: RoutingRequest | null;
}
const NO_HEADER: HeaderRouting = { preference: null, request: null };

/**
 * The `x-gray-routing` header's text read (`header_routing`): visible ASCII, at most ROUTING_HEADER_MAX_BYTES bytes, one
 * JSON object with no key stated twice at any depth. Its members are of two kinds that share no name, each read as the
 * body's member of that kind is: the preference's (PREFERENCE_FIELDS, as a body's `provider`: a refusal names no member)
 * and the routing parameters (appendix A, as a body's `routing`, naming the member it refuses). A member of neither is
 * refused as no routing parameter, before the preference's are read.
 */
function headerRouting(text: string): HeaderRouting {
  if (!visibleAscii(text)) refuseRouting(`The \`${ROUTING_HEADER}\` header must be visible ASCII text.`);
  if (text.length > ROUTING_HEADER_MAX_BYTES) refuseRouting(`The \`${ROUTING_HEADER}\` header is longer than ${ROUTING_HEADER_MAX_BYTES} bytes.`);
  let value: Json = null;
  try {
    value = parseStrict(text);
  } catch {
    // Refused below with what no object is.
  }
  if (!isObject(value)) refuseRouting(`The \`${ROUTING_HEADER}\` header must hold one JSON object, with no key stated twice.`);
  const params = routingRequest(value, PREFERENCE_MEMBERS);
  const own: JsonObject = {};
  for (const field of PREFERENCE_FIELDS) if (Object.hasOwn(value, field)) own[field] = value[field]!;
  const keys = Object.keys(value);
  return {
    preference: Object.keys(own).length === 0 ? null : requestPreference(own),
    request: keys.some((key) => !PREFERENCE_MEMBERS.has(key)) ? params : null,
  };
}

/**
 * A request's own preference (a body's `provider`, or the preference members of `ROUTING_HEADER`) read: one that states
 * `trusted_hosts` and `verifiable` together is `routing_ambiguous` with `TRUST_TWICE`, any other refusal
 * `routing_invalid` with the catalog's sentence.
 */
function requestPreference(value: Json): Preference {
  if (statesTrustTwice(value)) refuseRouting(TRUST_TWICE);
  const read = Preference.readWithReason(value);
  if (!read.ok) refuseRouting(read.reason);
  if (read.preference.statesPattern()) refuseRouting(HANDLE_ROUTING_REFUSED);
  return read.preference;
}

/** The deprecated `x-gray-routing-params` header's text read as the routing parameters (ROUTING_PARAMS_HEADER). */
function paramsHeaderRequest(text: string): RoutingRequest {
  if (!visibleAscii(text)) refuseRouting(`The \`${ROUTING_PARAMS_HEADER}\` header must be visible ASCII text.`);
  if (text.length > ROUTING_PARAMS_HEADER_MAX_BYTES) refuseRouting(`The \`${ROUTING_PARAMS_HEADER}\` header is longer than ${ROUTING_PARAMS_HEADER_MAX_BYTES} bytes.`);
  let value: Json;
  try {
    value = parseStrict(text);
  } catch {
    refuseRouting(`The \`${ROUTING_PARAMS_HEADER}\` header must hold one JSON object, with no key stated twice.`);
  }
  return routingRequest(value, NO_MEMBERS);
}

/** `member` of an object `body`, taken out of it (undefined: none). */
function takeMember(body: Json | null, member: string): Json | undefined {
  if (!isObject(body) || !Object.hasOwn(body, member)) return undefined;
  const value = body[member]!;
  delete body[member];
  return value;
}

/**
 * Takes a request's routing (`take_request_routing`), as every entry reads it: from a JSON `body` (null: a body with no
 * place for it, a multipart form) its `provider` (the preference) and its `routing` (the routing parameters), both
 * deleted from an object body so no upstream receives a member it did not define; and from `headers` the
 * `x-gray-routing` header (as `Headers.get` gives it: several values joined by `, `), which states either kind or both.
 * A header that does not read is refused first, whatever the body holds. A kind stated in the header and the body at
 * once is `routing_ambiguous`; a kind in one place and the other kind in the other is read from each. A header of
 * preference members alone, or `{}`, states no routing parameters (`request` null: the request is not explicit,
 * params.ts `resolveRoutingParams`). Deleting a member from the parsed body does not take it out of the bytes the
 * gateway forwards: the caller must still remove `/provider` and `/routing` in its rewrite plan (gateway lane/plan.ts
 * `rewriteDecisions`). A body's member is a value the body's parse already read, where a key stated twice keeps its
 * last value as every body field does; the header refuses one.
 *
 * The deprecated `x-gray-routing-params` header (ROUTING_PARAMS_HEADER) is a third place for the routing parameters,
 * read as before the one header: beside a body's `routing` or beside routing parameters in `x-gray-routing` it is
 * `routing_ambiguous` whatever the two say, before its text is read; beside a preference alone it is read.
 */
export function takeRequestRouting(body: Json | null, headers: HeaderSource): RequestRoutingTaken {
  const provider = takeMember(body, PROVIDER_MEMBER);
  const routing = takeMember(body, ROUTING_MEMBER);
  const text = headers.get(ROUTING_HEADER);
  const paramsText = headers.get(ROUTING_PARAMS_HEADER);
  const twice = (places: string, send = "Send them once.") => ({ ok: false, code: "routing_ambiguous", message: `The routing parameters were sent both ${places}. ${send}` }) as const;
  try {
    const header = text === null ? NO_HEADER : headerRouting(text);
    if (header.preference !== null && provider !== undefined) return { ok: false, code: "routing_ambiguous", message: null };
    if (header.request !== null && routing !== undefined) return twice(`as the \`${ROUTING_MEMBER}\` body field and in the \`${ROUTING_HEADER}\` header`);
    if (paramsText !== null && routing !== undefined) return twice(`as the \`${ROUTING_MEMBER}\` body field and in the \`${ROUTING_PARAMS_HEADER}\` header`);
    if (paramsText !== null && header.request !== null) return twice(`in the \`${ROUTING_HEADER}\` header and in the \`${ROUTING_PARAMS_HEADER}\` header, its deprecated earlier name`, `Send them once, in \`${ROUTING_HEADER}\`.`);
    const preference = header.preference ?? (provider === undefined ? Preference.DEFAULT : requestPreference(provider));
    if (header.request !== null) return { ok: true, preference, request: header.request, source: "header" };
    if (paramsText !== null) return { ok: true, preference, request: paramsHeaderRequest(paramsText), source: "header" };
    return routing === undefined ? { ok: true, preference, request: null, source: null } : { ok: true, preference, request: routingRequest(routing, NO_MEMBERS), source: "body" };
  } catch (error) {
    if (error instanceof RoutingRefused) return { ok: false, code: error.said === MODE_TWICE || error.said === TRUST_TWICE ? "routing_ambiguous" : "routing_invalid", message: error.said };
    throw error;
  }
}

// ---------------------------------------------------------------- the cache key of a session

/** Marks an entry a request may read but does not write, in an affinity key (`READ_ONLY`). */
export const READ_ONLY = "~";

/**
 * Marks the anchor of an affinity key (`ANCHOR`): the prefix of the prompt's first block (its first tool, else its
 * system prompt, else its first message's), which every turn of a conversation names, also once its breakpoints have
 * moved past the positions it reads back. It is no entry, never read nor written (`namedEntries` skips it): it seeds a
 * session's draw (session.ts `sessionSeed`, lead decision T26).
 */
export const ANCHOR = "^";

const encoder = new TextEncoder();

/** A length as Rust's `usize::to_le_bytes` on a 64-bit target: 8 bytes, little-endian. */
function lengthBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(8);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(length), true);
  return bytes;
}

/**
 * The affinity key of an Anthropic request that states a breakpoint (`prefix_key`). Anthropic has no key
 * field: an upstream entry is a hash of the prefix ending at a breakpoint, written only there, and a request
 * reads it by walking back from each of its own breakpoints (@gray/protocol `anthropicCache`). The key names
 * the entry at each breakpoint, which this request writes, and every position in those windows, longest
 * prefix first, which it may read; last, marked `ANCHOR`, the prefix of the first block. These are stability
 * hashes, not the provider's own.
 */
function prefixKey(seed: Uint8Array, body: Json): string | null {
  const blocks = promptBlocks("anthropic_messages", body);
  // A request marking more blocks than Anthropic takes is refused upstream and writes no entry, so it names none.
  const cache = anthropicCache(blocks, body);
  if (cache === undefined) return null;
  const last = cache.reads.length - 1;
  const hasher = sha256.create();
  hasher.update(seed);
  const prefixes: string[] = [];
  for (let index = 0; index <= last; index++) {
    const unit = blocks[index]!.digest();
    hasher.update(lengthBytes(unit.len));
    hasher.update(unit.sha256);
    prefixes.push(bytesToHex(hasher.clone().digest()));
  }
  const entries: string[] = [];
  for (let index = last; index >= 0; index--) {
    if (!cache.reads[index]) continue;
    entries.push(cache.writes.includes(index) ? prefixes[index]! : `${READ_ONLY}${prefixes[index]!}`);
  }
  entries.push(`${ANCHOR}${prefixes[0]!}`);
  return entries.join(" ");
}

/** The entries an affinity key names, in the order they are worth reading, each with whether the request writes it, its anchor left out (`named_entries`); a session key of kind `cache` is read so too (session.ts). */
export function namedEntries(key: string): (readonly [entry: string, written: boolean])[] {
  return key
    .split(" ")
    .filter((entry) => entry !== "" && !entry.startsWith(ANCHOR))
    .map((entry) => (entry.startsWith(READ_ONLY) ? ([entry.slice(READ_ONLY.length), false] as const) : ([entry, true] as const)));
}

/** The anchor an affinity key names, without its mark, or null when it names none (`key_anchor`; a session key of kind `cache` names it so too). */
export function keyAnchor(key: string): string | null {
  for (const token of key.split(" ")) if (token.startsWith(ANCHOR) && token.length > ANCHOR.length) return token.slice(ANCHOR.length);
  return null;
}

/**
 * The affinity key for one request, or null when it states no cache intent (`affinity_key`). Gray acts only
 * on a cache intent the request states: an explicit cache key, or an explicit Anthropic cache breakpoint; it
 * never infers one from the shape of a prompt. The key is opaque outside this module and session.ts, and the
 * workspace is part of every entry, so an entry can only ever be read or written by the workspace that created it.
 */
export function affinityKey(workspaceId: string, request: CanonicalRequest, body: Json): string | null {
  const hints = request.cache_hints;
  if (hints === null) return null;
  // `serde_json::to_vec(&(workspace_id, &request.model, request.protocol, signal))`.
  const seed = (signal: string) => encoder.encode(toJsonString([workspaceId, request.model, request.protocol, signal]));
  // A customer-supplied key: already forwarded upstream by design, so keying on it exposes nothing new.
  if (hints.key !== null) return bytesToHex(sha256(seed(`stated:${hints.key}`)));
  // The parser sets Anthropic's hints only from the breakpoint fields `prefixKey` reads too.
  if (!(hints.read || hints.write)) return null;
  return prefixKey(seed("prefix"), body);
}

/**
 * The server's session bounds (session.rs `SessionStore::default`): at most this many entries per workspace, for at
 * most this many workspaces, where the store lives in the server's process. A store built without bounds takes them
 * (session.ts `SessionStore`, the conformance fixtures' default); the gateway's isolate store takes its own,
 * AFFINITY_ENTRIES_PER_WORKSPACE and AFFINITY_WORKSPACES (@gray/config), sized from the isolate's memory.
 */
export const AFFINITY_PER_WORKSPACE = 512;
export const AFFINITY_WORKSPACES = 4096;
