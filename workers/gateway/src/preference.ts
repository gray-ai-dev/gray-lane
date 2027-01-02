import { label as clientLabel } from "@gray/client-apps";
import { ApiError } from "@gray/errors";
import { compareUtf8 } from "@gray/json";
import { LANE_PROTOCOLS } from "@gray/lane";
import type { Protocol } from "@gray/protocol";
import { HANDLE_ROUTING_REFUSED, Preference, SessionStore, isRoutingRef, parseTagPattern, sessionSeed, type Constraint, type PublishedRouteEntry, type RequestedSort, type RouteTag, type SessionRecord, type Tags, type TrustedHostId, type TtftPercentile, type UtilityResult } from "@gray/routing";
import { VERIFIED_HOST_WINDOW_MS } from "@gray/config/gateway";
import { bedrockHost, eligibleAt, laneServedKey, providerRef, routeServes, routeTierOf, supplierRef } from "@gray/snapshot";
export { routeTierOf };
import { LRUCache } from "lru-cache";
import type { PlanPreference } from "./plan-order.ts";
import type { GatewaySnapshot, RouteRecord } from "./snapshot.ts";

/**
 * Where the gateway applies a customer's routing preference (crates/gray-gateway/src/inference.rs
 * `layered_preference`, `layered_over`, `retain_admitted`, `unreadable_preference`, `unreadable_default`,
 * `unadmitted`, and request_log/capture.rs `preference_facts`), over @gray/routing's `Preference`
 * (routing.rs). Area `routing-preferences` pins these with the preference itself; `within_max_price` and
 * `bound_routes` are routes.ts's.
 *
 * A route's references are its endpoint's (`provider_ref`) and its supplier's (`supplier_ref`), the supplier
 * being the endpoint's workspace: a route record's `operator`.
 */

/** A level that stated a preference, as the request log names it (`layered_over`'s sources). */
export type PreferenceSource = "request" | "key" | "workspace";

/**
 * What layering reads of the snapshot (inference.rs `Snapshot`): the workspace defaults, the published routes
 * and the registered references (a `GatewaySnapshot` is one); its routes by their endpoint and supplier alone.
 */
export interface PreferenceSnapshot extends Pick<GatewaySnapshot, "routingDefaults" | "registered" | "published" | "handles"> {
  /** With each route's model, handle-free tier, and public tag, which a tag pattern is resolved against. */
  readonly routes: readonly { readonly operator: string; readonly endpointId: string; readonly model?: string; readonly tier?: string | null; readonly tag?: RouteTag }[];
}

/** Trailing OpenRouter-compatible model suffix opting into accelerated throughput-first routing. */
export const NITRO_SUFFIX = ":nitro";
/** A model name ending in it asks for confidential serving (`Preference.confidential`, confidential.ts). */
export const CONFIDENTIAL_SUFFIX = ":confidential";

/**
 * Strips a trailing `:nitro` suffix from `stated` unless `stated` matches a verbatim model id in the snapshot.
 * Preserves existing colon tags (such as `:abliterated`, `:uncensored`, `:free`) and never strips bare `":nitro"`.
 */
export function stripNitro(
  snapshot: { readonly routes: readonly { readonly model: string }[]; readonly mapped?: readonly { readonly model: string }[] },
  stated: string,
): { readonly model: string; readonly nitro: boolean } {
  if (!stated.endsWith(NITRO_SUFFIX) || stated.length <= NITRO_SUFFIX.length) return { model: stated, nitro: false };
  if (snapshot.mapped?.some((m) => m.model === stated) === true || snapshot.routes.some((r) => r.model === stated)) {
    return { model: stated, nitro: false };
  }
  return { model: stated.slice(0, -NITRO_SUFFIX.length), nitro: true };
}

/**
 * Takes a trailing `:confidential` off `stated`, unless the snapshot maps or routes the full name. Either way a name that
 * ends in it asks for confidential serving, so a listed name is never served without it.
 */
export function stripConfidential(snapshot: Parameters<typeof stripNitro>[0], stated: string): { readonly model: string; readonly confidential: boolean } {
  if (!stated.endsWith(CONFIDENTIAL_SUFFIX) || stated.length <= CONFIDENTIAL_SUFFIX.length) return { model: stated, confidential: false };
  if (snapshot.mapped?.some((m) => m.model === stated) === true || snapshot.routes.some((r) => r.model === stated)) return { model: stated, confidential: true };
  return { model: stated.slice(0, -CONFIDENTIAL_SUFFIX.length), confidential: true };
}

/**
 * The model a request's model string names and the selector it carries (inference.rs `untagged`, `model_tag`), for a
 * client that can only set a model string: `model@pattern` selects the routes of `model` the pattern matches, and
 * `model@<64-hex>` names a route's or a supplier's reference as `only: ["<64-hex>"]` does. A string the snapshot maps
 * or routes as a model is that model, whatever it holds; `routing_invalid` when what follows the first `@` is neither
 * a reference nor a pattern. Every API that serves a model reads its model string through here.
 */
export function untagged(
  snapshot: { readonly routes: readonly { readonly model: string }[]; readonly mapped?: readonly { readonly model: string }[] },
  stated: string,
): { readonly ok: true; readonly model: string; readonly tag: string | null } | { readonly ok: false; readonly code: "routing_invalid"; readonly message?: string } {
  const at = stated.indexOf("@");
  if (at < 0 || snapshot.mapped?.some((m) => m.model === stated) === true || snapshot.routes.some((r) => r.model === stated)) return { ok: true, model: stated, tag: null };
  const tag = stated.slice(at + 1);
  if (isRoutingRef(tag)) return { ok: true, model: stated.slice(0, at), tag };
  if (parseTagPattern(tag) !== null) return { ok: false, code: "routing_invalid", message: HANDLE_ROUTING_REFUSED };
  return { ok: false, code: "routing_invalid" };
}

/**
 * Takes the reference selector off every model string of a generation request (inference.rs `take_tags`): its `model`
 * and each of the `models` it lists (the requested one first among them). The models alone, and the selector of
 * each listed model in order (of the one model when it lists none); `tags` is empty when no model string
 * carries one, the usual request. Handle/tag patterns are refused (`400 routing_invalid`).
 */
export function takeTags(
  snapshot: Parameters<typeof untagged>[0],
  model: string,
  models: readonly string[],
):
  | { readonly ok: true; readonly model: string; readonly models: readonly string[]; readonly tags: readonly (string | null)[]; readonly nitro?: readonly boolean[]; readonly confidential?: readonly boolean[] }
  | { readonly ok: false; readonly code: "routing_invalid"; readonly message?: string } {
  const mayTag = model.includes("@") || models.some((m) => m.includes("@"));
  const mayNitro = model.endsWith(NITRO_SUFFIX) || models.some((m) => m.endsWith(NITRO_SUFFIX));
  const mayConfide = model.includes(CONFIDENTIAL_SUFFIX) || models.some((m) => m.includes(CONFIDENTIAL_SUFFIX));
  if (!mayTag && !mayNitro && !mayConfide) return { ok: true, model, models, tags: [] };
  const readOne = (stated: string) => {
    const u = untagged(snapshot, stated);
    if (!u.ok) return u;
    // The two suffixes are read in either order; the request that carries both is refused (intake.ts).
    const outer = stripConfidential(snapshot, u.model);
    const n = stripNitro(snapshot, outer.model);
    const inner = stripConfidential(snapshot, n.model);
    return { ok: true as const, model: inner.model, tag: u.tag, nitro: n.nitro, confidential: outer.confidential || inner.confidential };
  };
  const own = readOne(model);
  if (!own.ok) return own;
  const bare: string[] = [];
  const tags: (string | null)[] = [];
  const nitros: boolean[] = [];
  const confided: boolean[] = [];
  for (const listed of models) {
    const read = readOne(listed);
    if (!read.ok) return read;
    bare.push(read.model);
    tags.push(read.tag);
    nitros.push(read.nitro);
    confided.push(read.confidential);
  }
  const outTags = models.length === 0 ? [own.tag] : tags;
  const outNitro = models.length === 0 ? [own.nitro] : nitros;
  const anyTag = outTags.some((t) => t !== null);
  const anyNitro = outNitro.some(Boolean);
  const outConfidential = models.length === 0 ? [own.confidential] : confided;
  return {
    ok: true,
    model: own.model,
    models: bare,
    tags: anyTag ? outTags : [],
    ...(anyNitro ? { nitro: outNitro } : {}),
    ...(outConfidential.some(Boolean) ? { confidential: outConfidential } : {}),
  };
}

/**
 * Whether `route` is a candidate under the opt-in rule of a route with a tier (`tier_admitted`, `Preference.admitsTier`);
 * a route without one always is. Reads the handle-free `route.tier` independently of `route.tag` and supplier handles.
 * Only `:nitro`, `service_tier: "priority"`, and explicit 64-hex `provider_ref` opt in; stated routing parameters do not.
 */
export function tierAdmitted(
  preference: Preference,
  route: { readonly operator: string; readonly endpointId: string; readonly tier?: string | null; readonly tag?: RouteTag },
): boolean {
  const tier = routeTierOf(route);
  if (tier === null) return true;
  return preference.admitsTier(providerRef(route.operator, route.endpointId), tier);
}

/**
 * Whether opting in to tiered routes would make `route` a candidate it is not now: it has a tier the request did not
 * opt in to (`tierAdmitted`), and the request's lists admit it.
 */
export function awaitsMode(preference: Preference, route: { readonly operator: string; readonly endpointId: string; readonly tier?: string | null; readonly tag?: RouteTag }): boolean {
  if (tierAdmitted(preference, route)) return false;
  const [provider, supplier] = refsOf(route);
  return preference.admits(provider, supplier);
}

/** A route's two references, (route, supplier). */
export function refsOf(route: { readonly operator: string; readonly endpointId: string }): readonly [string, string] {
  return [providerRef(route.operator, route.endpointId), supplierRef(route.operator)];
}

const registeredBySnapshot = new WeakMap<PreferenceSnapshot, ReadonlySet<string>>();

/**
 * Every reference naming a registered endpoint (`Snapshot.registered`). A snapshot of gray-jobs always
 * carries them (snapshot.ts `gatewaySnapshotOf`); a test's own snapshot without them registers its routes'
 * endpoints, once per snapshot.
 */
export function registeredOf(snapshot: PreferenceSnapshot): ReadonlySet<string> {
  if (snapshot.registered !== undefined) return snapshot.registered;
  let refs = registeredBySnapshot.get(snapshot);
  if (refs === undefined) {
    refs = new Set(snapshot.routes.flatMap((r) => refsOf(r)));
    registeredBySnapshot.set(snapshot, refs);
  }
  return refs;
}

/** Every published route as its references and optional tier (`layered_over`'s `published`): the snapshot's, else its routes'. */
function publishedOf(snapshot: PreferenceSnapshot): readonly PublishedRouteEntry[] {
  if (snapshot.published !== undefined) return snapshot.published;
  return snapshot.routes.map((r) => {
    const tier = routeTierOf(r);
    return tier === null ? refsOf(r) : ([...refsOf(r), true, tier] as const);
  });
}

/** Buyer routing never resolves handle/tag patterns against snapshot handles or route tags (owner, 2026-12-22). */
export function tagsOf(_snapshot: PreferenceSnapshot, _model: string | null): Tags {
  return { routes: [], handles: {} };
}

/**
 * What a tag pattern names against `tags`, as `layeredOver` resolves a level holding it alone (`preference_levels`'s
 * `resolved`): the references the routing record tells a level's list leaving a route out by. None for what is no
 * pattern.
 */
export function patternRefs(tags: Tags, pattern: string): readonly string[] {
  const level = Preference.parseDefault(JSON.stringify({ only: [pattern] }));
  return typeof level === "string" ? [] : level.resolved(null, tags).only;
}

/** Which preference level(s) set each customer-facing restriction (`layeredOver`). */
export interface PreferenceSettingSources {
  readonly trustedHosts: readonly PreferenceSource[];
  readonly maxPrice: readonly PreferenceSource[];
  readonly filters: readonly PreferenceSource[];
}

export const EMPTY_PREFERENCE_SETTING_SOURCES: PreferenceSettingSources = Object.freeze({
  trustedHosts: Object.freeze([]),
  maxPrice: Object.freeze([]),
  filters: Object.freeze([]),
});

/** A request's layered preference and the levels that stated one, or the refusal of a default it cannot read. */
export type Layered =
  | { readonly ok: true; readonly preference: Preference; readonly sources: readonly PreferenceSource[]; readonly settingSources: PreferenceSettingSources }
  | { readonly ok: false; readonly code: "routing_default_invalid" };

function hasProviderFilter(level: Preference): boolean {
  return level.only.length > 0 || level.ignore.length > 0 || (!level.allowFallbacks && level.order.length > 0);
}

/**
 * Layers a request's routing preference over the defaults its API key and its workspace set
 * (`layered_preference` through `layered_over`): the key's stored default (`keyDefault`), the workspace's from
 * the snapshot, the published routes and the registered references. A stored default that cannot be parsed
 * refuses the request (the key's first): an organization's constraint is never silently dropped. With the
 * levels that stated something: `request`, `key`, `workspace`.
 *
 * `model` is the model the request is served as and `tag` the pattern its model string carried (`untagged`): a
 * level's tag patterns are resolved against that model's routes before the levels are layered.
 */
export function layeredOver(snapshot: PreferenceSnapshot, keyDefault: string | null, workspaceId: string, preference: Preference, model: string | null = null, tag: string | null = null): Layered {
  // A key's default is read without the mode r20 let it state (`parseKeyDefault`): no mode of it refuses the request.
  let key = keyDefault === null ? null : Preference.parseKeyDefault(keyDefault);
  if (key === "routing_default_invalid") return { ok: false, code: key };
  const stored = snapshot.routingDefaults?.[workspaceId];
  let workspace = stored === undefined ? null : Preference.parseDefault(stored);
  if (workspace === "routing_default_invalid") return { ok: false, code: workspace };
  // Tag patterns become references before anything below reads the lists; a request that states none, the
  // usual one, pays for none of this.
  if (tag !== null || [preference, key, workspace].some((level) => level !== null && level.statesPattern())) {
    const tags = tagsOf(snapshot, model);
    preference = preference.resolved(tag, tags);
    key = key?.resolved(null, tags) ?? null;
    workspace = workspace?.resolved(null, tags) ?? null;
  }
  // Only an order needs the published routes, to tell which of its names the filters still leave something
  // to order; most requests state none.
  const statesOrder = [preference, key, workspace].some((level) => level !== null && level.order.length > 0);
  const published = statesOrder ? publishedOf(snapshot) : [];
  const levels = [
    ["request", preference],
    ["key", key],
    ["workspace", workspace],
  ] as const;
  const sources = levels.filter(([, level]) => level !== null && !level.isDefault()).map(([source]) => source);
  const settingSources: PreferenceSettingSources = {
    trustedHosts: levels.filter(([, level]) => level !== null && level.verifiable).map(([source]) => source),
    maxPrice: levels.filter(([, level]) => level !== null && level.maxPrice !== null).map(([source]) => source),
    filters: levels.filter(([source, level]) => level !== null && (hasProviderFilter(level) || (source === "request" && tag !== null))).map(([source]) => source),
  };
  return { ok: true, preference: preference.layered(key, workspace, published, registeredOf(snapshot)), sources, settingSources };
}

/** How a request a `verifiable` preference leaves no route is refused (`unverifiable`). */
export type Unverifiable = "routing_filter_excluded_all" | "verifiable_routes_at_lane" | "verifiable_routes_unavailable";

/** Why `retainAdmitted` refuses a request. */
export type Unadmitted = "routing_unknown_provider" | Unverifiable;

/**
 * Whether a `lane_relay` route serves one of `models` on `protocol`, the API the client sent the request to, at Gray's
 * confidential VM at `now` (ms; `GatewaySnapshot.laneServed`, inference.rs `lane_serves`). The lane does not translate,
 * and tries the models a request lists in order, so the request is served there if one of them has such a route: what
 * a `verifiable` request the main gateway leaves nothing is told (`unverifiable`).
 */
export function laneServes(snapshot: Pick<GatewaySnapshot, "laneServed">, models: readonly string[], protocol: Protocol, now: number): boolean {
  const served = snapshot.laneServed;
  if (served === undefined) return false;
  return models.some((model) => {
    const until = served[laneServedKey(model, protocol)];
    return until !== undefined && routeServes(until, now);
  });
}

/**
 * How a request a `verifiable` preference leaves no route is refused (inference.rs `unverifiable`): in lane mode
 * (`atLane`) with `verifiable_routes_unavailable`, which names the preference that left nothing (it was
 * `routing_filter_excluded_all`, whose text names `only` and `ignore`: the walk of 2026-11-19), the request's next
 * listed model still tried there (`unadmitted`); elsewhere, where no route is verifiable, with where they are served
 * (`verifiable_routes_at_lane`) only when a verifiable route serves a model the request lists on its API there
 * (`laneServed`, `laneServes`), else with `verifiable_routes_unavailable`: a model API, Gemini, or a model no verifiable
 * route serves on that API.
 */
export function unverifiable(atLane: boolean, laneServed: boolean): Unverifiable {
  if (atLane) return "verifiable_routes_unavailable";
  return laneServed ? "verifiable_routes_at_lane" : "verifiable_routes_unavailable";
}

/**
 * Whether a reference the request itself names matches no registered endpoint or supplier (inference.rs
 * `unknown_reference`): a typo, refused `routing_unknown_provider` before anything else the preference decides
 * (`retainAdmitted`, `verifiableUpFront`).
 */
export function unknownReference(preference: Preference, registered: ReadonlySet<string>): boolean {
  return preference.selected().some((named) => !registered.has(named) && !preference.knows(named));
}

/** What `knownModel` and `verifiableUpFront` read of a snapshot: its routes' models, its mapped pairs, its lane pairs. */
export interface KnownModels {
  readonly routes: readonly {
    readonly model: string;
    readonly protocol?: Protocol;
    readonly baseUrl?: string;
    readonly hostEligibility?: RouteRecord["hostEligibility"];
  }[];
  readonly mapped?: readonly { readonly model: string }[];
  readonly laneServed?: Readonly<Record<string, number>>;
}

/**
 * Whether Gray knows `model` at all (inference.rs `known_model`): a route or a mapping of it on this gateway, verified
 * or not, on any API (`GatewaySnapshot.routes`, `mapped`), or a lane relay's route at the confidential VM on any API
 * (`laneServed`, which holds the lane's APIs alone).
 */
export function knownModel(snapshot: KnownModels, model: string): boolean {
  if (snapshot.routes.some((r) => r.model === model) || (snapshot.mapped?.some((m) => m.model === model) ?? false)) return true;
  const served = snapshot.laneServed;
  return served !== undefined && LANE_PROTOCOLS.some((protocol) => Object.hasOwn(served, laneServedKey(model, protocol)));
}

/**
 * The answer a `verifiable` request gets as soon as its preference is layered (`preference`, the first listed model's),
 * before any route is looked at, translated or admitted (inference.rs `verifiable_up_front`): no route of this gateway
 * is verifiable outside lane mode (`laneMode`), so the request is refused at once. A reference it names that matches
 * nothing registered is `routing_unknown_provider` first, as `retainAdmitted` has it. Then, when Gray knows a model it
 * lists (`knownModel`), `verifiable_routes_at_lane` if a lane relay's route serves one of `models` on `protocol` at the
 * confidential VM, an API the VM serves its clients (`laneApi`; `laneServes`), else `verifiable_routes_unavailable`
 * (`unverifiable`). Null otherwise: not `verifiable`, lane mode, or no listed model known anywhere, which keeps its
 * answer (`model_not_found`). Its refusal tries no next model (`unadmitted`): no model has a verifiable route here.
 */
export function verifiableUpFront(laneMode: boolean, snapshot: KnownModels, registered: ReadonlySet<string>, preference: Preference, models: readonly string[], protocol: Protocol, laneApi: boolean, now: number): Unadmitted | null {
  if (laneMode || !preference.verifiable) return null;
  if (unknownReference(preference, registered)) return "routing_unknown_provider";
  if (!models.some((model) => knownModel(snapshot, model))) return null;
  const officialAtLane = preference.admitsTrustedHost("official") && laneServes(snapshot, models, protocol, now);
  const bedrockAtLane =
    preference.admitsTrustedHost("aws-bedrock") &&
    snapshot.routes.some(
      (r) =>
        models.includes(r.model) &&
        r.protocol === protocol &&
        r.baseUrl !== undefined &&
        bedrockHost(r.baseUrl) !== null &&
        eligibleAt(r.hostEligibility, now, VERIFIED_HOST_WINDOW_MS),
    );
  return unverifiable(false, laneApi && (officialAtLane || bedrockAtLane));
}

/**
 * Whether Gray's confidential VM serves `model` on `protocol` as a client's API there (`laneApi`; inference.rs
 * `lane_model`): what a request for a model this gateway neither routes nor maps is told instead of `model_not_found`
 * (resolution.ts `unrouted`, `404 model_at_lane`). Not when the VM serves the model only on another API: it does not
 * translate, so that address would refuse the request too.
 */
export function laneModel(snapshot: Pick<GatewaySnapshot, "laneServed">, model: string, protocol: Protocol, laneApi: boolean, now: number): boolean {
  return laneApi && laneServes(snapshot, [model], protocol, now);
}

/**
 * Whether a route is verifiable (the `verifiable` preference, inference.rs `verifiable_route`): its record's `auth` is
 * `lane_relay`, a route that reaches an official vendor from inside Gray's confidential VM and is served at that VM's
 * address only.
 */
export function verifiableRoute(route: { readonly auth: RouteRecord["auth"] }): boolean {
  return route.auth === "lane_relay";
}

/** Where and when a request's routes are chosen, for `trustedRoute`. */
export interface TrustedRouteAt {
  /** The request arrived at the confidential entry (the lane), not the `api` address. */
  readonly atLane: boolean;
  /** This gateway's own clock, Unix ms. */
  readonly nowMs: number;
}

/**
 * Which canonical trusted host ID (`official` or `aws-bedrock`) `route` satisfies at `at`, or `null` when it is not
 * eligible as a trusted host.
 *
 * - `"official"`: a lane relay's route (`route.auth === "lane_relay"`), reaching an official vendor API from inside
 *   Gray's confidential VM.
 * - `"aws-bedrock"`: an AWS Bedrock Direct API route (`bedrockHost` of its base URL) at the confidential entry
 *   (`at.atLane`) whose endpoint is currently eligible (`eligibleAt`: checked with model invocation logging off and its
 *   inference profiles serving their models, the last pass at most VERIFIED_HOST_WINDOW_MS old by `at.nowMs`).
 */
export function trustedHostIdOfRoute(
  route: { readonly auth: RouteRecord["auth"]; readonly baseUrl: string; readonly hostEligibility?: RouteRecord["hostEligibility"] },
  at: TrustedRouteAt,
): TrustedHostId | null {
  if (route.auth === "lane_relay") return "official";
  if (at.atLane && bedrockHost(route.baseUrl) !== null && eligibleAt(route.hostEligibility, at.nowMs, VERIFIED_HOST_WINDOW_MS)) {
    return "aws-bedrock";
  }
  return null;
}

/**
 * Whether a route may serve a request kept to trusted hosts (`trusted_hosts: true`, `trusted_hosts: [...]`, or
 * `verifiable: true`, its earlier name): matches `trustedHostIdOfRoute(route, at)` against `allowed` (when `allowed`
 * is `null`, any verified trusted host is admitted; when `allowed` is an array of canonical host IDs, only matching
 * host IDs are admitted; an empty array admits nothing).
 *
 * The owner put AWS Bedrock in the same trust tier as the vendors' official APIs on that strict condition
 * (2026-12-16: 「不行 直接把aws和原厂视为一个等级」, then 「要这个啊」 for the checked version over trusting the host
 * and TLS alone). A missing, stale, stripped or unreadable state is not eligible, so the route keeps serving
 * unrestricted requests and serves no trusted one. Only at the confidential entry (review F21): at the `api` address a
 * prompt would reach AWS through Cloudflare, outside any TEE. Every other Direct API route, an official vendor host
 * among them, stays out. Private pools keep `verifiableRoute`; this ruling is not theirs.
 */
export function trustedRoute(
  at: TrustedRouteAt,
  allowed: readonly TrustedHostId[] | null = null,
): (route: { readonly auth: RouteRecord["auth"]; readonly baseUrl: string; readonly hostEligibility?: RouteRecord["hostEligibility"] }) => boolean {
  return (route) => {
    const hostId = trustedHostIdOfRoute(route, at);
    if (hostId === null) return false;
    return allowed === null || allowed.includes(hostId);
  };
}

/**
 * Drops the routes the customer's own preference excludes (`retain_admitted`). Every request path applies
 * it, so `only` and `ignore` mean the same thing whichever API a request is sent to.
 *
 * A reference the request names that matches no registered endpoint is a client error and says so
 * (`routing_unknown_provider`), routes or none; one that exists but is not eligible for this request is
 * reported separately (`routing_filter_excluded_all`), so a caller can tell a typo from supply that is
 * momentarily unusable. A stored default's names are not checked here but when the default is stored.
 *
 * The `verifiable` preference keeps the verifiable routes alone (those `verifiable` admits: `verifiableRoute` at every
 * call), before the other filters. A request it leaves nothing is refused with `refused` (`unverifiable`: where they are
 * served, or that none serves this model on its API, in lane mode too). Outside lane mode a
 * `verifiable` request is answered before any route is looked at (`verifiableUpFront`), so there the filter meets none
 * but one for a model Gray does not know, which has no route either; it is kept correct for it, and serves lane mode.
 */
export function retainAdmitted<R>(
  preference: Preference,
  registered: ReadonlySet<string>,
  routes: readonly R[],
  refs: (route: R) => readonly [string, string],
  verifiable: (route: R) => boolean,
  refused: Unverifiable,
): { readonly ok: true; readonly routes: readonly R[] } | { readonly ok: false; readonly code: Unadmitted } {
  if (unknownReference(preference, registered)) return { ok: false, code: "routing_unknown_provider" };
  if (preference.isDefault() || routes.length === 0) return { ok: true, routes };
  const candidates = preference.verifiable ? routes.filter(verifiable) : routes;
  if (candidates.length === 0) return { ok: false, code: refused };
  const kept = candidates.filter((route) => {
    const [provider, supplier] = refs(route);
    return preference.admits(provider, supplier);
  });
  if (kept.length === 0) return { ok: false, code: "routing_filter_excluded_all" };
  return { ok: true, routes: kept };
}

/**
 * Whether a model check's own preference (the request's, before the stored defaults are layered over it, which only
 * narrow it) pins one route (docs/model-authenticity-workflow.md, "Probes are not billed"; Workers only): exactly one
 * reference in `only`, fallbacks refused, and one model (no `models` fallbacks, `parsed.models` empty). The reference
 * must not be a supplier's, which names every endpoint of its workspace: an endpoint's (`provider_ref`) is one route of
 * the model. One that names no endpoint is left to routing, which refuses it as any request's
 * (`routing_unknown_provider`, or no route), so the probe of an endpoint gone since its plan gets the usual answer.
 */
export function modelCheckPinned(own: Preference, models: readonly string[], snapshot: PreferenceSnapshot): boolean {
  if (models.length > 0 || own.allowFallbacks || own.only.length !== 1) return false;
  const named = own.only[0]!;
  const suppliers = snapshot.published?.map(([, supplier]) => supplier) ?? snapshot.routes.map((r) => supplierRef(r.operator));
  return !suppliers.includes(named);
}

/** The answer to a model check whose preference does not pin one route (`modelCheckPinned`): 400, before anything is held or sent. */
export function modelCheckUnpinned(): ApiError {
  return new ApiError(400, "model_check_unpinned");
}

/** The answer to a request whose own preference (a model string's tag, `takeTags`) is refused with `code`: `routing_invalid` or `routing_ambiguous`, 400 (`unreadable_preference`). */
export function unreadablePreference(code: "routing_invalid" | "routing_ambiguous", message?: string): ApiError {
  const error = new ApiError(400, code);
  return message === undefined ? error : error.withMessage(message);
}

/**
 * 400 for a request whose routing @gray/routing `takeRequestRouting` refused: `routing_invalid` or `routing_ambiguous`,
 * with its message naming the member (public_errors.rs `routing_refused`, docs/utility-routing.md "Request parameters"),
 * or the catalog's sentence where it names none (null: a preference's refusal, `unreadable_preference`).
 */
export function routingRefused(code: "routing_invalid" | "routing_ambiguous", message: string | null): ApiError {
  const error = new ApiError(400, code);
  return message === null ? error : error.withMessage(message);
}

/** From this value on a best value is written with its power of ten (public_errors.rs `SCIENTIFIC_FROM`). */
const SCIENTIFIC_FROM = 1e9;

/**
 * `x` written with `places` decimals, rounded down, or up with `up`: a best value shown so still fails the constraint it
 * failed (public_errors.rs `shown`). From 1e9 on it is four significant digits and the power of ten (`1.235e20`),
 * written by hand: Rust's `{:e}` and `toExponential` differ. The power is found by multiplying by ten and the digits
 * rounded the same way, with only the arithmetic both runtimes do alike. Null for a value no message can show (not
 * finite, negative).
 */
function shown(x: number, places: 0 | 1 | 4, up: boolean): string | null {
  if (!Number.isFinite(x) || x < 0) return null;
  const round = (value: number) => (up ? Math.ceil(value) : Math.floor(value));
  if (x >= SCIENTIFIC_FROM) {
    let power = 1;
    let exponent = 0;
    while (power * 10 <= x) {
      power *= 10;
      exponent += 1;
    }
    let digits = round((x / power) * 1_000);
    if (digits >= 10_000) {
      digits = 1_000;
      exponent += 1;
    }
    return `${Math.floor(digits / 1_000)}.${String(digits % 1_000).padStart(3, "0")}e${exponent}`;
  }
  const whole = round(x * [1, 10, 100, 1_000, 10_000][places]!);
  if (places === 0) return BigInt(whole).toString();
  const unit = 10n ** BigInt(places);
  const n = BigInt(whole);
  return `${n / unit}.${(n % unit).toString().padStart(places, "0")}`;
}

/**
 * 400 for a request every candidate of whose model failed `constraint` (public_errors.rs `constraint_excluded_all`,
 * docs/utility-routing.md "Constraints and the price cap"): the price cap `routing_max_price_excluded_all`, the others
 * `routing_filter_excluded_all`, as the customer's own filters answer. The message names the constraint (for
 * `max_ttft_ms`, `percentile`, the one whose check emptied the set) and `best`, the best value among the routes that
 * constraint saw (for `min_context_tokens`, the model's window; null when unknown). Like those filters it is the model's
 * lack of an eligible provider: a model the customer listed next may still serve the request.
 */
export function constraintsExcludedAll(constraint: Constraint, best: number | null, percentile: TtftPercentile | null = null): ApiError {
  const value = (places: 0 | 1 | 4, up: boolean) => (best === null ? null : shown(best, places, up));
  if (constraint === "max_price_multiple") {
    const multiple = value(4, true);
    return new ApiError(400, "routing_max_price_excluded_all")
      .withMessage(
        multiple === null
          ? "No provider of this model is priced within `max_price_multiple` of the model's reference price. Raise or remove `max_price_multiple` in your routing parameters, or choose another model."
          : `No provider of this model is priced within \`max_price_multiple\` of the model's reference price: the lowest multiple among them is ${multiple}. Raise or remove \`max_price_multiple\` in your routing parameters, or choose another model.`,
      )
      .withHelp("models");
  }
  let said: string | null = null;
  let name: string = constraint;
  switch (constraint) {
    case "min_availability": {
      const v = value(4, false);
      said = v === null ? null : `the highest availability among them is ${v}`;
      break;
    }
    case "max_ttft_ms": {
      const v = value(0, true);
      if (percentile !== null) name = `max_ttft_ms.${percentile}`;
      said = v === null ? null : percentile === null ? `the lowest time to first token among them is ${v} ms` : `the lowest ${percentile} time to first token among them is ${v} ms`;
      break;
    }
    case "min_tps": {
      const v = value(1, false);
      said = v === null ? null : `the highest throughput among them is ${v} tokens per second`;
      break;
    }
    case "min_context_tokens": {
      const v = value(0, false);
      said = v === null ? "the model's context window is not known" : `the model's context window is ${v} tokens`;
      break;
    }
  }
  return new ApiError(400, "routing_filter_excluded_all")
    .withMessage(
      said === null
        ? `No provider of this model meets your routing constraint \`${name}\`. Relax \`${name}\` in your routing parameters, or choose another model.`
        : `No provider of this model meets your routing constraint \`${name}\`: ${said}. Relax \`${name}\` in your routing parameters, or choose another model.`,
    )
    .withHelp("models");
}

/**
 * 400 `routing_reference_price_unavailable` for a request that sets `max_price_multiple` on a model without a reference
 * price (public_errors.rs `reference_price_unavailable`, docs/utility-routing.md "Constraints and the price cap"): that
 * model alone is refused, before any filter runs, and the next model of a `models` list may still serve the request;
 * this is the answer when none can.
 */
export function referencePriceUnavailable(model: string): ApiError {
  return new ApiError(400, "routing_reference_price_unavailable").withMessage(
    `The model \`${model}\` has no reference price yet, so \`max_price_multiple\` cannot be applied to it. Remove \`max_price_multiple\`, or choose another model.`,
  );
}

/** The answer to a request of `model` that `rankByUtility` left no route for (`constraintsExcludedAll`, `referencePriceUnavailable`; public_errors.rs `utility_refusal`); null for an order. */
export function utilityRefusal(result: UtilityResult, model: string): ApiError | null {
  if (result.ok) return null;
  if (result.constraint === "reference_price_unavailable") return referencePriceUnavailable(model);
  return constraintsExcludedAll(result.constraint, result.best, result.percentile ?? null);
}

/**
 * The answer to a request whose key's or workspace's stored default `layeredOver` cannot read
 * (`routing_default_invalid`, `unreadable_default`): 503, since the request is not at fault and an
 * organization's constraint is never dropped.
 */
export function unreadableDefault(code: "routing_default_invalid"): ApiError {
  return new ApiError(503, code);
}

/**
 * How a generation request answers a preference `retainAdmitted` refused with `code` (`unadmitted`), 400
 * either way: filters that leave this model nothing are its lack of an eligible provider, so a model the
 * customer listed next may serve the request (`next`), and so is, in lane mode (`atLane`), a `verifiable`
 * preference that leaves this model nothing (`verifiable_routes_unavailable`); a reference naming nothing registered
 * is the request's, which no other model would change, and so is a `verifiable` preference outside the lane, where no
 * model has a verifiable route (`verifiable_routes_at_lane`, `verifiable_routes_unavailable`).
 */
export function unadmitted(code: Unadmitted, atLane = false): { readonly next: boolean; readonly error: ApiError } {
  const next = code === "routing_filter_excluded_all" || (atLane && code === "verifiable_routes_unavailable");
  return { next, error: new ApiError(400, code) };
}

function sourceKeyOf(sources: readonly PreferenceSource[] | undefined): string {
  if (sources === undefined || sources.length === 0) return "";
  const seen = new Set(sources);
  return (["request", "key", "workspace"] as const).filter((s) => seen.has(s)).join("+");
}

function trustedHostsSubject(key: string): string {
  switch (key) {
    case "key":
      return 'Your API key is set to "Trusted hosts only"';
    case "request":
      return 'This request sets `trusted_hosts: true` ("Trusted hosts only")';
    case "workspace":
      return 'Your workspace routing default is set to "Trusted hosts only"';
    case "request+key":
      return 'Both this request and your API key require "Trusted hosts only"';
    case "key+workspace":
      return 'Both your API key and workspace routing default require "Trusted hosts only"';
    case "request+workspace":
      return 'Both this request and your workspace routing default require "Trusted hosts only"';
    case "request+key+workspace":
      return 'Your request, API key, and workspace routing default require "Trusted hosts only"';
    default:
      return 'Your request, API key, or workspace routing setting requires "Trusted hosts only"';
  }
}

/**
 * What an answer for want of a route adds when the catalog holds routes of `model` that serve only the clients their
 * relays name: that fact and those clients, or null without such a route. It reads the catalog alone, never the request's
 * client: the answer's size is in the lane's record, so words that depended on the client would tell it
 * (docs/confidential-lane-stack-routing.md, route `accepted_clients` allowlists).
 */
export function clientLimitsSentence(routes: readonly { readonly model: string; readonly acceptedClients?: readonly string[] }[], model: string): string | null {
  const clients = [...new Set(routes.filter((r) => r.model === model).flatMap((r) => r.acceptedClients ?? []))].sort(compareUtf8).map(clientLabel);
  return clients.length === 0 ? null : `Some routes for this model accept only specific clients (${clients.join(", ")}).`;
}

/** The 503 `no_available_provider` of a model with such routes (`clientLimitsSentence`); any other error, or a model without them, as it is. */
export function withClientLimits(error: ApiError, sentence: string | null): ApiError {
  return sentence === null || error.code !== "no_available_provider" ? error : error.withMessage(`No verified provider can serve this model right now. ${sentence} Choose another model.`);
}

/**
 * Actionable 400 `verifiable_routes_unavailable`: tells the caller which setting (`request`, `key`, `workspace`)
 * required "Trusted hosts only", whether standard routes serve the model on this API, and the direct Console URLs.
 */
export function verifiableUnavailableError(options: {
  readonly model?: string | null;
  readonly sources?: readonly PreferenceSource[];
  readonly standardAvailable?: boolean;
  /** `clientLimitsSentence` of the model. */
  readonly clientLimits?: string | null;
}): ApiError {
  const key = sourceKeyOf(options.sources);
  const subject = trustedHostsSubject(key);
  const model = options.model ?? null;
  const availability =
    options.standardAvailable === true && model !== null
      ? `\`${model}\` currently has no trusted-host route on this API (standard routes are available)`
      : model !== null
        ? `no trusted host serves \`${model}\` on this API (trusted hosts serve the Messages, Chat Completions, and Responses APIs)`
        : "no trusted host serves this model on this API (trusted hosts serve the Messages, Chat Completions, and Responses APIs)";
  let action: string;
  switch (key) {
    case "key":
      action = 'Turn off "Trusted hosts only" on this API key (under Edit > More options) to allow standard routes, or choose a model served by trusted hosts.';
      break;
    case "request":
      action = "Remove `trusted_hosts: true` from your request to allow standard routes, or choose a model served by trusted hosts.";
      break;
    case "workspace":
      action = "Update your workspace routing default to allow standard routes, or choose a model served by trusted hosts.";
      break;
    case "request+key":
      action = 'Remove `trusted_hosts: true` from your request and turn off "Trusted hosts only" on this API key (under Edit > More options) to allow standard routes, or choose a model served by trusted hosts.';
      break;
    case "key+workspace":
      action = 'Turn off "Trusted hosts only" on this API key (under Edit > More options) and update your workspace routing default to allow standard routes, or choose a model served by trusted hosts.';
      break;
    case "request+workspace":
      action = "Remove `trusted_hosts: true` from your request and update your workspace routing default to allow standard routes, or choose a model served by trusted hosts.";
      break;
    case "request+key+workspace":
      action = 'Remove `trusted_hosts: true` from your request, turn off "Trusted hosts only" on this API key (under Edit > More options), and update your workspace routing default to allow standard routes, or choose a model served by trusted hosts.';
      break;
    default:
      action = 'Turn off "Trusted hosts only" on your API key (or remove `trusted_hosts: true` from your request or workspace routing default) to use standard routes, or choose a model served by trusted hosts.';
      break;
  }
  return new ApiError(400, "verifiable_routes_unavailable")
    .withMessage(`${subject}, and ${availability}. ${action}${options.clientLimits == null ? "" : ` ${options.clientLimits}`}`)
    .withHelp(key === "request" ? "models" : "keys_and_models");
}

/**
 * Actionable 400 `verifiable_routes_at_lane`: tells the caller which setting required "Trusted hosts only" and names
 * the direct API address (`entryOrigin`) to call instead.
 */
export function verifiableAtLaneError(entryOrigin: string, sources?: readonly PreferenceSource[], viaLegacyApi = false): ApiError {
  const key = sourceKeyOf(sources);
  const subject = trustedHostsSubject(key);
  let turnOff: string;
  switch (key) {
    case "request":
      turnOff = "remove `trusted_hosts: true` from your request";
      break;
    case "key":
      turnOff = 'turn off "Trusted hosts only" on your API key (under Edit > More options)';
      break;
    case "workspace":
      turnOff = "update your workspace routing default";
      break;
    case "request+key":
      turnOff = 'remove `trusted_hosts: true` from your request and turn off "Trusted hosts only" on your API key (under Edit > More options)';
      break;
    case "key+workspace":
      turnOff = 'turn off "Trusted hosts only" on your API key (under Edit > More options) and update your workspace routing default';
      break;
    case "request+workspace":
      turnOff = "remove `trusted_hosts: true` from your request and update your workspace routing default";
      break;
    case "request+key+workspace":
      turnOff = 'remove `trusted_hosts: true` from your request, turn off "Trusted hosts only" on your API key (under Edit > More options), and update your workspace routing default';
      break;
    default:
      turnOff = 'turn off "Trusted hosts only" on your API key (or remove `trusted_hosts: true` from your request or workspace routing default)';
      break;
  }
  const where = viaLegacyApi
    ? `which requires calling ${entryOrigin} directly instead of routing through an older API address. Update your base URL to ${entryOrigin}, or ${turnOff}.`
    : `which is only available when calling ${entryOrigin} directly, not this address. Send this request to ${entryOrigin}, or ${turnOff}.`;
  return new ApiError(400, "verifiable_routes_at_lane")
    .withMessage(`${subject}, ${where}`)
    .withHelp("keys");
}

/**
 * Actionable 400 `routing_filter_excluded_all`: names which setting level(s) (`request`, `key`, `workspace`) hold the
 * provider filter (`only`, `ignore`, or `allow_fallbacks: false`) that excluded every route of `model`.
 */
export function routingFilterExcludedError(model: string, sources?: readonly PreferenceSource[]): ApiError {
  const key = sourceKeyOf(sources);
  let where: string;
  let action: string;
  switch (key) {
    case "request":
      where = "This request's provider filter (`only`, `ignore`, or `allow_fallbacks: false`)";
      action = "Relax the provider filter in your request, or choose another model.";
      break;
    case "key":
      where = "Your API key's routing filter (`only`, `ignore`, or `allow_fallbacks: false`)";
      action = "Update this API key's routing settings, or choose another model.";
      break;
    case "workspace":
      where = "Your workspace's routing filter (`only`, `ignore`, or `allow_fallbacks: false`)";
      action = "Update your workspace routing default, or choose another model.";
      break;
    case "request+key":
      where = "The provider filter on this request and your API key (`only`, `ignore`, or `allow_fallbacks: false`)";
      action = "Relax the filter in your request and API key settings, or choose another model.";
      break;
    case "key+workspace":
      where = "The provider filter on your API key and workspace routing default (`only`, `ignore`, or `allow_fallbacks: false`)";
      action = "Update your API key and workspace routing settings, or choose another model.";
      break;
    case "request+workspace":
      where = "The provider filter on this request and your workspace routing default (`only`, `ignore`, or `allow_fallbacks: false`)";
      action = "Relax the filter in your request and workspace routing default, or choose another model.";
      break;
    case "request+key+workspace":
      where = "The provider filter on your request, API key, and workspace routing default (`only`, `ignore`, or `allow_fallbacks: false`)";
      action = "Relax your provider filter settings, or choose another model.";
      break;
    default:
      where = "Your routing provider filter (`only`, `ignore`, or `allow_fallbacks: false` in your request, API key, or workspace settings)";
      action = "Relax the provider filter, or choose another model.";
      break;
  }
  return new ApiError(400, "routing_filter_excluded_all")
    .withMessage(`${where} excludes every provider currently serving \`${model}\`. ${action}`)
    .withHelp(key === "request" ? "models" : "keys_and_models");
}

/**
 * Actionable 400 `routing_max_price_excluded_all`: names which setting level(s) (`request`, `key`, `workspace`) set
 * the `max_price` limit that excluded every route of `model`.
 */
export function routingMaxPriceExcludedError(model: string, sources?: readonly PreferenceSource[]): ApiError {
  const key = sourceKeyOf(sources);
  let limitDesc: string;
  let action: string;
  switch (key) {
    case "request":
      limitDesc = "this request's `max_price` limit";
      action = "Raise or remove `max_price` in your request, or choose another model.";
      break;
    case "key":
      limitDesc = "your API key's max price limit";
      action = "Raise or clear Max price on this API key (under Edit > More options > Advanced), or choose another model.";
      break;
    case "workspace":
      limitDesc = "your workspace routing default's `max_price` limit";
      action = "Raise or clear `max_price` in your workspace routing default, or choose another model.";
      break;
    case "request+key":
      limitDesc = "the `max_price` limit on this request and your API key";
      action = "Raise or clear `max_price` in your request and API key settings (under Edit > More options > Advanced), or choose another model.";
      break;
    case "key+workspace":
      limitDesc = "the `max_price` limit on your API key and workspace routing default";
      action = "Raise or clear Max price on your API key and workspace routing default, or choose another model.";
      break;
    case "request+workspace":
      limitDesc = "the `max_price` limit on this request and your workspace routing default";
      action = "Raise or clear `max_price` in your request and workspace routing default, or choose another model.";
      break;
    case "request+key+workspace":
      limitDesc = "the `max_price` limit on your request, API key, and workspace routing default";
      action = "Raise or clear your max price limits, or choose another model.";
      break;
    default:
      limitDesc = "your `max_price` limit (set on your request, API key, or workspace routing default)";
      action = "Raise or clear the max price limit, or choose another model.";
      break;
  }
  return new ApiError(400, "routing_max_price_excluded_all")
    .withMessage(`No provider of \`${model}\` is priced within ${limitDesc}. ${action}`)
    .withHelp(key === "request" ? "models" : "keys_and_models");
}

/**
 * What the request log records of a layered preference (request_log/capture.rs `preference_facts`; the wide
 * event's `routing_preference_sources`, `routing_order_len`, ...): the levels that stated one, the lengths
 * of its lists, its sort, whether it sets a price ceiling, `allow_fallbacks` and its affinity mode.
 *
 * `order` and `ignore` count the layered lists; `only` counts the request's own (`Preference.ownOnlyLen`;
 * product lead, 2026-10-23, release 4 decision 10), since layering keeps every level's allow list in
 * `narrowedBy` and leaves its own `only` empty: counting that gave 0 whoever stated one.
 */
export interface PreferenceFacts {
  readonly sources: readonly PreferenceSource[];
  readonly order: number;
  readonly only: number;
  readonly ignore: number;
  readonly sort: RequestedSort | null;
  readonly maxPrice: boolean;
  readonly allowFallbacks: boolean;
  readonly affinity: "auto" | "off";
}

export function preferenceFacts(preference: Preference, sources: readonly PreferenceSource[]): PreferenceFacts {
  return {
    sources,
    order: preference.order.length,
    only: preference.ownOnlyLen(),
    ignore: preference.ignore.length,
    sort: preference.sort,
    maxPrice: preference.maxPrice !== null,
    allowFallbacks: preference.allowFallbacks,
    affinity: preference.affinity,
  };
}

/** What the plan's ordering reads of a layered preference (plan-order.ts `PlanPreference`), over a route record's references. */
export function planPreference<R extends { readonly record: { readonly operator: string; readonly endpointId: string } }>(preference: Preference): PlanPreference<R> {
  return {
    ordered: preference.order.length > 0,
    position: (route) => {
      if (preference.order.length === 0) return undefined;
      const [provider, supplier] = refsOf(route.record);
      return preference.position(provider, supplier) ?? undefined;
    },
    affinityAllowed: preference.affinityAllowed(),
  };
}

let isolateStore: { readonly store: SessionStore; readonly perWorkspace: number; readonly workspaces: number } | null = null;

/**
 * The isolate's session store (docs/utility-routing.md "Sessions"; the server's `InferenceRuntime` holds one per
 * process), which replaces its cache affinity map. A session lives only here: an isolate that starts empty, or a
 * session whose next request another isolate serves, is not established there, and the session key as the seed of
 * the draw makes that isolate draw the same provider in most cases. Bounded as the affinity map was, by
 * AFFINITY_ENTRIES_PER_WORKSPACE and AFFINITY_WORKSPACES (the names kept). One store per isolate; a configuration with
 * other bounds starts a new one.
 */
export function isolateSessions(cfg: { readonly affinityEntriesPerWorkspace: number; readonly affinityWorkspaces: number }): SessionStore {
  const held = isolateStore;
  if (held !== null && held.perWorkspace === cfg.affinityEntriesPerWorkspace && held.workspaces === cfg.affinityWorkspaces) return held.store;
  const store = new SessionStore(cfg.affinityEntriesPerWorkspace, cfg.affinityWorkspaces);
  isolateStore = { store, perWorkspace: cfg.affinityEntriesPerWorkspace, workspaces: cfg.affinityWorkspaces };
  return store;
}

/**
 * Bounded per-`SessionStore` markers for sessions whose pinned route returned a pre-dial `relay_declined` /
 * `relay_pacing_declined`. Keyed by `(workspaceId, sessionSeed(key))` and scoped to the declined record's
 * `(endpointId, establishedAt)` so a subsequent turn redraws instead of sticking to the declining route,
 * while a newer `sessions.answered` record automatically supersedes the marker.
 */
const DECLINED_SESSIONS_MAX = 4096;
const declinedSessions = new WeakMap<SessionStore, LRUCache<string, { readonly endpointId: string; readonly establishedAt: number }>>();

function declinedSessionKey(workspaceId: string, key: string): string {
  return `${workspaceId}\u0000${sessionSeed(key)}`;
}

/** Marks the session pin `(endpointId, establishedAt)` as declined so later turns redraw instead of keeping it. */
export function markSessionDeclined(store: SessionStore, workspaceId: string, key: string, endpointId: string, establishedAt: number): void {
  let table = declinedSessions.get(store);
  if (table === undefined) {
    table = new LRUCache({ max: DECLINED_SESSIONS_MAX });
    declinedSessions.set(store, table);
  }
  table.set(declinedSessionKey(workspaceId, key), { endpointId, establishedAt });
}

/** True when `record` matches a session pin whose route declined and has not been re-established since. */
export function isSessionDeclined(store: SessionStore, workspaceId: string, key: string, record: Pick<SessionRecord, "endpointId" | "establishedAt">): boolean {
  const marked = declinedSessions.get(store)?.get(declinedSessionKey(workspaceId, key));
  return marked !== undefined && marked.endpointId === record.endpointId && marked.establishedAt === record.establishedAt;
}

const PAUSED_CARRIES_MAX = 4096;
const pausedCarries = new WeakMap<SessionStore, LRUCache<string, number>>();

/**
 * A relay declined a probe that a warm session's request carried (plan-order.ts `orderPlan`): until `untilMs` no other
 * warm session of this isolate carries the probe of `rankKey`. The decline moves neither the circuit nor the probe's
 * due time, so without this every later turn of every warm session would try the declining relay first.
 */
export function pauseWarmCarry(store: SessionStore, rankKey: string, untilMs: number): void {
  let table = pausedCarries.get(store);
  if (table === undefined) {
    table = new LRUCache({ max: PAUSED_CARRIES_MAX });
    pausedCarries.set(store, table);
  }
  table.set(rankKey, untilMs);
}

/** Whether a decline still keeps warm sessions from carrying the probe of `rankKey` at `nowMs` (`pauseWarmCarry`). */
export function warmCarryPaused(store: SessionStore, rankKey: string, nowMs: number): boolean {
  const until = pausedCarries.get(store)?.get(rankKey);
  return until !== undefined && nowMs < until;
}

/** Clears any declined marker for `(workspaceId, key)` once a route actually serves the conversation. */
export function clearSessionDeclined(store: SessionStore, workspaceId: string, key: string): void {
  declinedSessions.get(store)?.delete(declinedSessionKey(workspaceId, key));
}

/**
 * Bounded per-`SessionStore` markers for session pins established while the default 1.5× failover price guard was off
 * (e.g. `price_overflow: "allow"`, explicit `max_price`, or private pool). Keyed by `(workspaceId, sessionSeed, endpointId,
 * establishedAt)` so an overflow failover cannot keep bypassing subsequent guarded requests or workspace `capped` locks.
 */
const UNGUARDED_SESSIONS_MAX = 4096;
const unguardedSessions = new WeakMap<SessionStore, LRUCache<string, true>>();

function unguardedSessionKey(workspaceId: string, key: string, endpointId: string, establishedAt: number): string {
  return `${workspaceId}\u0000${sessionSeed(key)}\u0000${endpointId}\u0000${establishedAt}`;
}

/** Marks the session pin `(endpointId, establishedAt)` as established with the default price-overflow guard off. */
export function markSessionUnguarded(store: SessionStore, workspaceId: string, key: string, endpointId: string, establishedAt: number): void {
  let table = unguardedSessions.get(store);
  if (table === undefined) {
    table = new LRUCache({ max: UNGUARDED_SESSIONS_MAX });
    unguardedSessions.set(store, table);
  }
  table.set(unguardedSessionKey(workspaceId, key, endpointId, establishedAt), true);
}

/** True when `record` was established by a request whose default price-overflow guard was off. */
export function isSessionUnguarded(store: SessionStore, workspaceId: string, key: string, record: Pick<SessionRecord, "endpointId" | "establishedAt">): boolean {
  return unguardedSessions.get(store)?.get(unguardedSessionKey(workspaceId, key, record.endpointId, record.establishedAt)) === true;
}
