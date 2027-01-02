import { emitStructuredLog } from "@gray/config/wide-log";
import { ENTRY_TRANSLATED_APIS, entryTranslations, entryTranslationTargets, type EntryOffer } from "@gray/snapshot";
import { isConfidentialView } from "./confidential.ts";
import type { Protocol } from "@gray/protocol";
import { PolicyError, TranslationPolicy } from "@gray/translation";
import { type GatewaySnapshot, type RouteRecord, namesOnly } from "./snapshot.ts";

/**
 * The cross-protocol hook (the server's `select_translation` and `StreamStage`,
 * crates/gray-gateway/src/inference.rs and translation/; @gray/translation, docs/cloudflare-
 * native/translation.md section 3). Native routes always win, including their failures; a
 * translation is considered only when a request has no native route and an operator listed that
 * exact model and client protocol. Translated bodies are made from the parse, so only tier A bodies
 * can be translated (docs/cloudflare-native.md section 3 and section 12 item 11).
 *
 * The operator's policy travels with the snapshot (`GatewaySnapshot.translation`, the document of
 * the server's `translation_policy`), as the server reads it with its snapshot; a snapshot without
 * one translates nothing.
 *
 * The confidential entry reads no operator policy: it translates by its own rule (`entryRules`,
 * docs/design/lane-provider-routes.md section 10).
 */

/** What the request path and the listings read of a translation rule: the APIs a (model, client API) pair is translated onto, in order. */
export interface TranslationRules {
  upstreams(model: string, client: Protocol): readonly Protocol[] | undefined;
}

let parsed: { readonly version: number; readonly text: string | undefined; readonly policy: TranslationPolicy } | null = null;

/** The snapshot's translation policy, parsed once per version. A document that does not parse translates nothing, with an alert. */
export function translationPolicy(snapshot: GatewaySnapshot): TranslationPolicy {
  if (parsed !== null && parsed.version === snapshot.version && parsed.text === snapshot.translation) return parsed.policy;
  let policy = TranslationPolicy.empty();
  if (snapshot.translation !== undefined) {
    try {
      policy = TranslationPolicy.parse(snapshot.translation);
    } catch (error) {
      if (!(error instanceof PolicyError)) throw error;
      emitStructuredLog({ level: "alert", event: "translation_policy_invalid", version: snapshot.version, message: error.message }, { stream: "error" });
    }
  }
  parsed = { version: snapshot.version, text: snapshot.translation, policy };
  return policy;
}

/** No translation at all. */
export const NO_TRANSLATION: TranslationRules = { upstreams: () => undefined };

/**
 * The confidential entry's rule over the routes it serves (@gray/snapshot `entryTranslations`, the one rule the entry's
 * routing, its listings and the catalog read; the owner's decision of 2026-11-21): a request on a text API for a model
 * the entry has no route of on that API, lane relay or endpoint route, live or not, is translated onto the other text
 * APIs on which the model has endpoint routes there. A lane relay's route is never a target. None when `off`.
 */
export function entryRulesOver(offers: Iterable<EntryOffer>, off: boolean): TranslationRules {
  const table = entryTranslations(offers, off);
  return table.size === 0 ? NO_TRANSLATION : { upstreams: (model, client) => table.get(model)?.get(client) };
}

/** Per snapshot object: a confidential view (confidential.ts) and its snapshot are read side by side. */
const entryRulesBySnapshot = new WeakMap<GatewaySnapshot, TranslationRules>();

/** Whether a request read through `snapshot` may be translated onto `route`: never a lane relay's, a marked one inside a confidential view alone. */
function translatable(snapshot: GatewaySnapshot, route: RouteRecord): boolean {
  return route.auth !== "lane_relay" && (route.attestedUpstream !== true || isConfidentialView(snapshot));
}

/**
 * `entryRulesOver` the entry's lane snapshot (every route of which is a lane relay's or an endpoint route the entry
 * serves, excluding stack routes published with `STACK_UNCOVERED_TRAFFIC_UNTIL_MS` so an uncovered or decline-suppressed
 * stack route never blocks cross-protocol translation onto healthy endpoint routes), off while the snapshot says
 * ConfigDO's ENTRY_TRANSLATION is (`entryTranslation`). Built once per snapshot.
 */
export function entryRules(snapshot: GatewaySnapshot, excludeEndpoint?: (route: RouteRecord) => boolean): TranslationRules {
  if (excludeEndpoint === undefined) {
    const held = entryRulesBySnapshot.get(snapshot);
    if (held !== undefined) return held;
    const rules = entryRulesOver(
      snapshot.routes
        .filter((r) => !namesOnly(r) && r.availabilityDown !== true)
        .map((r) => ({ model: r.model, protocol: r.protocol, endpoint: translatable(snapshot, r) })),
      snapshot.entryTranslation === "off",
    );
    entryRulesBySnapshot.set(snapshot, rules);
    return rules;
  }
  return entryRulesOver(
    snapshot.routes
      .filter((r) => !namesOnly(r) && r.availabilityDown !== true)
      .map((r) => ({
        model: r.model,
        protocol: r.protocol,
        endpoint: translatable(snapshot, r) && !excludeEndpoint(r),
      })),
    snapshot.entryTranslation === "off",
  );
}

/**
 * The entry's rule for a request whose native routes the capability filter left out (routes.ts `capable`): `entryRules`
 * gives a (model, API) pair no targets while the model has a route of its own on that API at the entry, so that a native
 * route comes first, its failures included. A route that cannot carry the request in its mode (one proved for buffered
 * answers only, taking a streamed request) is no native route for that request, and the request's native set is empty
 * after filtering (docs/design/cross-protocol-translation.md, "When to translate"). It is then translated onto the APIs
 * `entryRules` would name if the model had no route on `client` there: each other text API on which the model has an
 * endpoint route at the entry, never a lane relay's route. Every other pair reads `entryRules`. None while the snapshot's
 * switch is off. The caller decides that the capability filter, and nothing else, left the request no native route.
 */
export function entryRulesWithout(snapshot: GatewaySnapshot, model: string, client: Protocol, excludeEndpoint?: (route: RouteRecord) => boolean): TranslationRules {
  const rules = entryRules(snapshot, excludeEndpoint);
  if (snapshot.entryTranslation === "off") return rules;
  const endpoint = (api: Protocol) =>
    snapshot.routes.some(
      (r) =>
        r.model === model &&
        r.protocol === api &&
        translatable(snapshot, r) &&
        !namesOnly(r) &&
        r.availabilityDown !== true &&
        (excludeEndpoint === undefined || !excludeEndpoint(r)),
    );
  const targets = entryTranslationTargets(client, () => false, endpoint);
  if (targets.length === 0) return rules;
  return { upstreams: (m, c) => (m === model && c === client ? targets : rules.upstreams(m, c)) };
}

interface MixedSnapshotIndex {
  readonly entryTargets: Map<string, Map<Protocol, readonly Protocol[]>>;
  readonly routesByModel: Map<string, readonly RouteRecord[]>;
}

const mixedSnapshotIndex = new WeakMap<GatewaySnapshot, MixedSnapshotIndex>();

function indexForMixed(snapshot: GatewaySnapshot): MixedSnapshotIndex {
  let indexed = mixedSnapshotIndex.get(snapshot);
  if (indexed !== undefined) return indexed;
  const byModel = new Map<string, Set<Protocol>>();
  const routesByModel = new Map<string, RouteRecord[]>();
  for (const r of snapshot.routes) {
    if (r.reservedFor !== undefined || namesOnly(r) || !ENTRY_TRANSLATED_APIS.includes(r.protocol)) continue;
    let modelRoutes = routesByModel.get(r.model);
    if (modelRoutes === undefined) {
      modelRoutes = [];
      routesByModel.set(r.model, modelRoutes);
    }
    modelRoutes.push(r);
    if (!translatable(snapshot, r)) continue;
    let protos = byModel.get(r.model);
    if (protos === undefined) {
      protos = new Set();
      byModel.set(r.model, protos);
    }
    protos.add(r.protocol);
  }
  const entryTargets = new Map<string, Map<Protocol, readonly Protocol[]>>();
  for (const [m, protos] of byModel) {
    const ordered = ENTRY_TRANSLATED_APIS.filter((api) => protos.has(api));
    const byClient = new Map<Protocol, readonly Protocol[]>();
    for (const api of ENTRY_TRANSLATED_APIS) {
      const targets = ordered.length === 1 && ordered[0] === api ? [] : ordered.filter((p) => p !== api);
      if (targets.length > 0) byClient.set(api, targets);
    }
    if (byClient.size > 0) entryTargets.set(m, byClient);
  }
  indexed = { entryTargets, routesByModel };
  mixedSnapshotIndex.set(snapshot, indexed);
  return indexed;
}

/**
 * Other text APIs (`ENTRY_TRANSLATED_APIS`, excluding `client`) on which `model` has at least one non-`namesOnly`,
 * non-`lane_relay`, non-attested endpoint route in `snapshot` for unified mixed-protocol ranking.
 *
 * Unlike `entryRules` (which hides targets whenever a native route exists so `/v1/models` `translated: true` badges
 * keep naming translation-only offers), this returns cross-protocol endpoint targets even when native routes exist.
 * Cached once per `GatewaySnapshot` so single-protocol models return `undefined` in one O(1) Map lookup with zero
 * per-request allocations. Callers still apply dynamic attested-host and liveness filters per candidate route.
 */
export function entryMixedTranslationTargets(
  snapshot: GatewaySnapshot,
  model: string,
  client: Protocol,
): readonly Protocol[] | undefined {
  if (snapshot.entryTranslation === "off" || !ENTRY_TRANSLATED_APIS.includes(client)) return undefined;
  return indexForMixed(snapshot).entryTargets.get(model)?.get(client);
}

/**
 * Non-`namesOnly`, non-reserved text-API routes of `model` in `snapshot`, indexed once per snapshot so mixed-protocol
 * candidate collection touches only `model`'s routes rather than scanning every route in the snapshot.
 */
export function mixedModelCandidateRoutes(snapshot: GatewaySnapshot, model: string): readonly RouteRecord[] {
  return indexForMixed(snapshot).routesByModel.get(model) ?? [];
}

/**
 * The rules a gateway reads for a request or a listing: the entry's own in lane mode; none for a request the
 * confidential entry forwarded here (docs/design/one-address.md: the entry translates for itself, so translated content
 * never comes through Cloudflare to be translated here, and the entry's copy of this gateway's model list names only
 * the APIs it serves natively); else the operator's policy.
 */
export function translationRules(snapshot: GatewaySnapshot, lane: boolean, viaEntry: boolean, excludeEndpoint?: (route: RouteRecord) => boolean): TranslationRules {
  if (lane) return entryRules(snapshot, excludeEndpoint);
  return viaEntry ? NO_TRANSLATION : translationPolicy(snapshot);
}
