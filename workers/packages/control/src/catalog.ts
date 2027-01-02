import { closedHourAssessment, HOUR_MS, hourStartMs, publicAssessment, standingExpiresAt, type PublicAssessment, type StoredRoute } from "@gray/model-check";
import { billsUnits, customerRate, tokenRates, type CustomerRate } from "@gray/holds";
import { label as clientLabel } from "@gray/client-apps";
import { compareUtf8, type Json, type JsonObject } from "@gray/json";
import { SERVICE_TIER_NAMES, type Protocol, type ServiceTierName } from "@gray/protocol";
import {
  OFFICIAL_PRICE_MAX_AGE_MS,
  OFFICIAL_PRICE_MAX_FUTURE_SKEW_MS,
  STANDARD_WORKLOAD,
  evaluateOfficialReferenceAnchor,
  exceedsDefaultPriceOverflowGuard,
  isGenerationPriceAnchorProtocol,
  tokenWorkloadCostUsd,
  type OfficialCheckedRouteRates,
  type OfficialReferenceAnchorCost,
  type OfficialReferenceTarget,
  type PriceAnchorMeter,
} from "@gray/routing/price-band";
import {
  allOfferTokenRateSets,
  hasTimeWindowsOfferTerms,
  MAX_LONG_CONTEXT_THRESHOLD,
  MIN_LONG_CONTEXT_THRESHOLD,
  nextTimeWindowTransitionMs,
  resolvedServiceTiersOf,
  resolvedTokenRatesAt,
  type OfferTimeWindow,
  type ResolvedLongContextRates,
  type ResolvedServiceTierRates,
  type TimeWindowLongContextRates,
} from "./time-windows.ts";

/**
 * The public catalog (crates/gray-gateway/src/inference.rs `public_catalog`, `listed_supply`; catalog.rs):
 * the published routes that carry a billable approved quote, grouped by model, with customer prices (the
 * quote plus the platform fee), the capabilities each route's signed probe report proved, and the models
 * listed within the last seven days that have no route now, with reason categories only. Pure: whoever
 * holds the published routes (the snapshot's writer) builds it; GET /api/v1/catalog serves it.
 */

/** How long a model that lost its last route is listed as unavailable (`UNAVAILABLE_WINDOW_MS`). */
export const UNAVAILABLE_WINDOW_MS = 7 * 24 * 60 * 60 * 1000;
/** How often the listed models' last-seen time is stored while nothing else changes (`PRESENCE_HEARTBEAT_MS`). */
export const PRESENCE_HEARTBEAT_MS = 60_000;

/** The public catalog's reason for a model with no route (catalog.rs `Reason`), in its declaration order. */
/**
 * Why a model listed lately has no route now, in the server's order. `declining`: its route's relay declined every request
 * for it (@gray/snapshot declining.ts); the listing alone drops such a route, routing still tries it. `model_check_held`: a model
 * check holds its route back from customers. gray-jobs never writes it in the catalog's text (standing.ts `reasons`): the
 * console says it of a route whose checks operators publish, and `provider_suspended` of any other.
 */
export const CATALOG_REASONS = ["verification_expired", "verification_failed", "no_approved_price", "price_expired", "provider_paused", "provider_suspended", "model_check_held", "provider_withdrawn", "recovering", "declining"] as const;
export type CatalogReason = (typeof CATALOG_REASONS)[number];

/** Native service-tier token rates on an approved offer (`OfferServiceTierTerms`). */
export interface CatalogServiceTierTerms {
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
  readonly long_context?: TimeWindowLongContextRates | null;
}

/** The prices of an approved quote the catalog reads (`OfferTerms`, micro-USD per million). */
export interface CatalogTerms {
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
  readonly media: {
    readonly image_input_microusd_per_million: number | null;
    readonly audio_input_microusd_per_million: number | null;
    readonly image_output_microusd_per_million: number | null;
    readonly audio_output_microusd_per_million: number | null;
    readonly unit_prices: Readonly<Record<string, number>>;
    /** What a video offer charges for reference media beside its unit price (@gray/snapshot `OfferMediaTerms`): micro-USD per image or second. */
    readonly input_unit_prices?: Readonly<Record<string, number | undefined>> | null;
    readonly input_video_second_prices?: Readonly<Record<string, number | undefined>> | null;
    readonly input_images_free?: number | null;
  };
  readonly service_region: string | null;
  /** Optional handle-free opt-in route tier (`"fast"`, `"priority"`, etc.). */
  readonly tier?: string | null;
  readonly long_context?: TimeWindowLongContextRates | null;
  readonly service_tiers?: Readonly<Partial<Record<ServiceTierName, CatalogServiceTierTerms>>> | null;
  readonly serviceTiers?: Readonly<Partial<Record<ServiceTierName, ResolvedServiceTierRates>>> | null;
  readonly time_windows?: readonly OfferTimeWindow[] | null;
}

/** One published route (inference.rs `Route`), as the catalog sees it. */
export interface CatalogRoute {
  readonly endpoint_id: string;
  readonly workspace_id: string;
  /** The mapping's requested model: the catalog's model id. */
  readonly model: string;
  readonly protocol: Protocol;
  /** Unix seconds: the earlier of its verification's and its provider snapshot's expiry. */
  readonly expires: number;
  /** ModelTrace's routing weight of the route's binding, from its latest record however old; null without one (`Route::behavioral_score`). */
  readonly behavioral_score: number | null;
  /** What ModelTrace found of the route, on a chat API it probes, once a round ran on it (`Route::model_check`); absent or null: none listed. */
  readonly model_check?: CatalogModelCheck | null;
  /**
   * Proved by the route's signed probe report (`verified_capabilities`); on a confidential route, the vendor's: what its
   * endpoint declares that the model's reference specification states (gray-jobs src/catalog.ts `confidentialCapabilities`).
   */
  readonly capabilities: readonly string[];
  /** The route's approved quote, or none; past `eligible_until` the route has none (`Route::quote`). */
  readonly offer: { readonly eligible_until: number; readonly terms: CatalogTerms } | null;
  /**
   * A confidential-lane route (decided 2026-11-17: the Models page lists one list, each route saying whether it is
   * confidential): served only at the lane's entry origin, never by the main API. It has no console verification, so it
   * carries no ModelTrace check or weight, and its capabilities are the vendor's (`capabilities`). Absent: a main-lane
   * route (the server's only kind).
   */
  readonly confidential?: boolean;
  /**
   * An endpoint route the entry can be sent to now, on an endpoint Gray operations marked as an attested upstream
   * (`EndpointConfig.attested_upstream`, docs/design/attested-upstream-rollout.md). Like a `confidential` one it is
   * served at the lane's entry origin only and is never translated onto; unlike it, it is no lane relay's. The mark
   * alone decides (owner, 2026-12-24); it says nothing of an attestation's result. Absent: not marked. A marked route that is not routable is not listed.
   */
  readonly attested_upstream?: true;
  /**
   * Verification status for a confidential stack route: `"passed"` once its budgeted daily check passed,
   * `"not_checked"` (or absent) before its first check or on a non-stack lane relay.
   */
  readonly verification_status?: "passed" | "not_checked";
  /**
   * The supplier's public handle, when its workspace chose to be named on the Models page (inference.rs
   * `Snapshot.names`, owner 2026-11-18). Absent: an anonymous supplier, listed by its pseudonyms only.
   */
  readonly name?: string;
  /**
   * The relay's allowlist of the clients the route serves (`lane_stack_routes.accepted_clients`, confirmed
   * @gray/client-apps ids; Gray writes none). Absent: every client (Brief 10 T2.3).
   */
  readonly accepted_clients?: readonly string[];
  /**
   * True when the route is held from customer routing by its model check (`SnapshotRoute.modelCheckHeld`).
   * Excluded from price-overflow anchors and Option C candidate evaluation to match gateway `modelPriceFloorAnchors`.
   */
  readonly model_check_held?: boolean;
}

/**
 * A route the catalog lists while it is down (docs/provider-uptime.md "Rows kept while down"; catalog.rs `DownRoute`):
 * offered, not published now, and served within the uptime window, as the catalog step's uptime observation found it.
 */
export interface CatalogDownRoute {
  readonly endpoint_id: string;
  readonly workspace_id: string;
  readonly model: string;
  readonly protocol: Protocol;
  /** Its approved offer: its own end date as `eligible_until` (Unix seconds; `LATEST_END_DATE` without one) and its terms. */
  readonly offer: { readonly eligible_until: number; readonly terms: CatalogTerms };
  /** A confidential-lane relay's route (`CatalogRoute.confidential`). */
  readonly confidential?: boolean;
  /** On an attested upstream (`CatalogRoute.attested_upstream`): Gray does not check it (`routeModelCheck`). The catalog's document does not say it of a route listed down. */
  readonly attested_upstream?: true;
  /** Verification status for a down confidential stack route (`"not_passed"` after a failed daily check; `"not_checked"` otherwise). */
  readonly verification_status?: "not_passed" | "not_checked";
  /** The supplier's public handle, when its workspace chose to be named (`CatalogRoute.name`). */
  readonly name?: string;
}

/** Whether the confidential entry may translate a request onto `route`, as the gateway decides it: never onto a lane relay's or an attested upstream's. */
const translationTarget = (route: CatalogRoute): boolean => route.confidential !== true && route.attested_upstream !== true;

/** ModelTrace's check of a route as buyers see it (mixing.rs `ModelCheck`). */
export interface CatalogModelCheck {
  /** `consistent`, `suspected` (more answers unlike the declared model than a genuine endpoint shows), `checking` or `not_covered`. */
  readonly status: "consistent" | "suspected" | "checking" | "not_covered";
  /** What ranking multiplies the route's score by, 0.05 to 1. */
  readonly routing_weight: number;
  /** The answers and unlike answers the latest decision counted, or, before one, the window's. */
  readonly answers: number;
  readonly unlike: number;
  readonly threshold: number | null;
  /** The window's answers, oldest first, a letter each: `d` declared, `o` another bank model, `n` not a model's numbers, `u` unusable. */
  readonly recent: string;
  readonly checked_at_ms: number | null;
}

/**
 * What the catalog keeps of a route's model check (control_model_check_routes, @gray/model-check), as the
 * snapshot writer's catalog step read it: the stored route (its assessments slimmed to status and observation time) and
 * the binding's epoch at the step (`epochOf` of its credential generation and configuration fingerprint).
 */
export interface CatalogModelCheckV2 {
  readonly stored: StoredRoute;
  readonly currentEpoch: string;
}

/** The key of a route's model check: endpoint, model and protocol, joined by NUL, which none of them holds. */
export const modelCheckKey = (r: { readonly endpoint_id: string; readonly model: string; readonly protocol: string }): string => `${r.endpoint_id}\u0000${r.model}\u0000${r.protocol}`;

/**
 * The /api/v2 catalog's model checks: each route's kept model check (`byRoute`, by `modelCheckKey`) and whether Gray
 * checks a route (`checked`: a model it checks, on an API its method probes).
 */
export interface CatalogModelCheckV2Input {
  readonly byRoute: Readonly<Record<string, CatalogModelCheckV2>>;
  readonly checked: (model: string, protocol: Protocol) => boolean;
}

/**
 * A route's public assessment at `nowMs` by the unified closed-hour rule (@gray/model-check `closedHourAssessment`,
 * at the start of the current UTC hour): `not_covered` for a route Gray does not check, a confidential one or an attested upstream's.
 */
export function routeModelCheck(input: CatalogModelCheckV2Input, route: { readonly endpoint_id: string; readonly model: string; readonly protocol: Protocol; readonly confidential?: boolean; readonly attested_upstream?: true }, nowMs: number): PublicAssessment {
  const covered = route.confidential !== true && route.attested_upstream !== true && input.checked(route.model, route.protocol);
  const kept = input.byRoute[modelCheckKey(route)];
  const epoch = kept?.currentEpoch ?? "";
  return publicAssessment(closedHourAssessment(kept?.stored ?? null, epoch, covered, hourStartMs(nowMs)).assessment);
}

/** A public assessment as the catalog's JSON writes it: the hour an integer. */
function modelCheckV2Json(a: PublicAssessment): JsonObject {
  return { status: a.status, observed_hour_ms: a.observed_hour_ms === null ? null : BigInt(a.observed_hour_ms) };
}

/**
 * When a v2 listing must be rendered again for its model checks: the next UTC hour's start, when a listed route (live
 * or retained while down) was observed within the current hour, which the closed-hour rule reveals then; otherwise the
 * first hour's start at which a listed route's positive standing has passed its twelve hours and reads Checking
 * (@gray/model-check `standingExpiresAt`). Infinity when neither comes.
 */
export function modelCheckRevealAt(input: CatalogModelCheckV2Input, routes: readonly { readonly endpoint_id: string; readonly model: string; readonly protocol: string }[], nowMs: number): number {
  const asOf = hourStartMs(nowMs);
  let at = Number.POSITIVE_INFINITY;
  for (const r of routes) {
    const kept = input.byRoute[modelCheckKey(r)];
    if (kept === undefined) continue;
    if (kept.stored.observedAtMs >= asOf) return asOf + HOUR_MS;
    const expires = standingExpiresAt(closedHourAssessment(kept.stored, kept.currentEpoch, true, asOf).assessment, asOf);
    if (expires !== null && expires < at) at = expires;
  }
  return at;
}

/** A model listed within UNAVAILABLE_WINDOW_MS that has no route now (catalog.rs `UnavailableModel`). */
export interface UnavailableModel {
  readonly id: string;
  readonly protocols: readonly string[];
  readonly reasons: readonly CatalogReason[];
  /** When Gray last listed it, Unix milliseconds. */
  readonly since_ms: number;
}

/** A model's public metadata (model_records.rs `ModelRecord::public`), as JSON. */
export type CatalogMetadata = Json;

const u64 = (n: number): bigint | undefined => (Number.isSafeInteger(n) && n >= 0 ? BigInt(n) : undefined);

interface CustomerTokenRates {
  readonly input: bigint;
  readonly output: bigint;
  readonly cacheRead: bigint | undefined;
  readonly cacheWrite: bigint | undefined;
  readonly cacheWrite1h: bigint | undefined;
}

function customerTokenRatesOf(
  t: {
    readonly input: number;
    readonly output: number;
    readonly cacheRead: number | null;
    readonly cacheWrite: number | null;
    readonly cacheWrite1h: number | null;
  },
  feeBps: number,
): CustomerTokenRates | null {
  const rate = (price: number): bigint | undefined => {
    const p = u64(price);
    return p === undefined ? undefined : customerRate(p, feeBps);
  };
  const optional = (price: number | null): { ok: true; value: bigint | undefined } | { ok: false } => {
    if (price === null) return { ok: true, value: undefined };
    const v = rate(price);
    return v === undefined ? { ok: false } : { ok: true, value: v };
  };
  const input = rate(t.input);
  const output = rate(t.output);
  const cacheRead = optional(t.cacheRead);
  const cacheWrite = optional(t.cacheWrite);
  const cacheWrite1h = optional(t.cacheWrite1h);
  if (input === undefined || output === undefined || !cacheRead.ok || !cacheWrite.ok || !cacheWrite1h.ok) return null;
  return { input, output, cacheRead: cacheRead.value, cacheWrite: cacheWrite.value, cacheWrite1h: cacheWrite1h.value };
}

function pricingJsonOf(rates: CustomerTokenRates, feeBps: number): JsonObject {
  const effective = tokenRates({ ...rates, feeBps, media: {} });
  return {
    input_microusd_per_million: rates.input,
    output_microusd_per_million: rates.output,
    cache_read_microusd_per_million: effective.cacheRead,
    cache_write_microusd_per_million: effective.cacheWrite,
    cache_write_1h_microusd_per_million: effective.cacheWrite1h,
  };
}

function longContextJsonOf(lc: ResolvedLongContextRates | null, feeBps: number): JsonObject | null {
  if (lc === null) return null;
  const threshold = lc.thresholdInputTokens;
  if (!Number.isSafeInteger(threshold) || threshold < MIN_LONG_CONTEXT_THRESHOLD || threshold > MAX_LONG_CONTEXT_THRESHOLD) {
    return null;
  }
  const lcRates = customerTokenRatesOf(lc, feeBps);
  if (lcRates === null) return null;
  return {
    threshold_input_tokens: BigInt(threshold),
    ...pricingJsonOf(lcRates, feeBps),
  };
}

function serviceTiersJsonOf(
  serviceTiers: Readonly<Partial<Record<string, ResolvedServiceTierRates>>> | null | undefined,
  feeBps: number,
): { readonly ok: true; readonly value: JsonObject | null } | { readonly ok: false } {
  if (serviceTiers == null) return { ok: true, value: null };
  const out: JsonObject = {};
  for (const name of [...SERVICE_TIER_NAMES].sort(compareUtf8)) {
    const tierRates = serviceTiers[name];
    if (tierRates == null) continue;
    const rates = customerTokenRatesOf(tierRates, feeBps);
    if (rates === null) return { ok: false };
    const entry: JsonObject = pricingJsonOf(rates, feeBps);
    if (tierRates.longContext !== null) {
      const lcJson = longContextJsonOf(tierRates.longContext, feeBps);
      if (lcJson === null) return { ok: false };
      entry.long_context = lcJson;
    }
    out[name] = entry;
  }
  return { ok: true, value: Object.keys(out).length > 0 ? out : null };
}

/** `CustomerRate::from_quote` with no selectors: every price plus the fee, resolved at `atMs` when provided, or none when one does not convert. */
export function customerRateOf(terms: CatalogTerms, feeBps: number, atMs?: number): CustomerRate | null {
  const rate = (price: number): bigint | undefined => {
    const p = u64(price);
    return p === undefined ? undefined : customerRate(p, feeBps);
  };
  const optional = (price: number | null): { ok: true; value: bigint | undefined } | { ok: false } => {
    if (price === null) return { ok: true, value: undefined };
    const v = rate(price);
    return v === undefined ? { ok: false } : { ok: true, value: v };
  };
  // `supplier_media`: each set media price as a u64, the unit price of no selector the `*` one.
  const supplier = [terms.media.image_input_microusd_per_million, terms.media.audio_input_microusd_per_million, terms.media.image_output_microusd_per_million, terms.media.audio_output_microusd_per_million, terms.media.unit_prices["*"] ?? null];
  if (supplier.some((p) => p !== null && u64(p) === undefined)) return null;
  const media = supplier.map((p) => optional(p));
  if (media.some((m) => !m.ok)) return null;
  // Validate base and every time window (including long_context thresholds and rates) so a malformed schedule or long-context tier fails closed.
  const rateSets = allOfferTokenRateSets(terms);
  let baseTokens: CustomerTokenRates | null = null;
  for (let i = 0; i < rateSets.length; i++) {
    const rs = rateSets[i]!;
    const tokens = customerTokenRatesOf(rs, feeBps);
    if (tokens === null) return null;
    if (rs.longContext !== null && longContextJsonOf(rs.longContext, feeBps) === null) return null;
    if (i === 0) baseTokens = tokens;
  }
  if (baseTokens === null) return null;
  if (!serviceTiersJsonOf(resolvedServiceTiersOf(terms), feeBps).ok) return null;
  const activeTokens = atMs === undefined || !hasTimeWindowsOfferTerms(terms) ? baseTokens : customerTokenRatesOf(resolvedTokenRatesAt(terms, atMs), feeBps);
  if (activeTokens === null) return null;
  const v = (m: { ok: true; value: bigint | undefined } | { ok: false }) => (m.ok ? m.value : undefined);
  return {
    input: activeTokens.input,
    output: activeTokens.output,
    cacheRead: activeTokens.cacheRead,
    cacheWrite: activeTokens.cacheWrite,
    cacheWrite1h: activeTokens.cacheWrite1h,
    feeBps,
    media: { imageInput: v(media[0]!), audioInput: v(media[1]!), imageOutput: v(media[2]!), audioOutput: v(media[3]!), unit: v(media[4]!) },
  };
}

/** Each set price of `prices` plus the fee, keys in byte order; null when none is set. */
function customerPrices(prices: Readonly<Record<string, number | undefined>> | null | undefined, feeBps: number): JsonObject | null {
  const out: JsonObject = {};
  for (const [key, price] of Object.entries(prices ?? {}).sort(([a], [b]) => compareUtf8(a, b))) {
    const p = price == null ? undefined : u64(price);
    const c = p === undefined ? undefined : customerRate(p, feeBps);
    if (c !== undefined) out[key] = c;
  }
  return Object.keys(out).length > 0 ? out : null;
}

/** serde's form of customer `MediaRates`: set components only. */
function mediaJson(rate: CustomerRate): JsonObject {
  const out: JsonObject = {};
  if (rate.media.imageInput !== undefined) out.image_input_microusd_per_million = rate.media.imageInput;
  if (rate.media.audioInput !== undefined) out.audio_input_microusd_per_million = rate.media.audioInput;
  if (rate.media.imageOutput !== undefined) out.image_output_microusd_per_million = rate.media.imageOutput;
  if (rate.media.audioOutput !== undefined) out.audio_output_microusd_per_million = rate.media.audioOutput;
  if (rate.media.unit !== undefined) out.unit_microusd_per_million = rate.media.unit;
  return out;
}

export interface ListedRoute {
  readonly route: CatalogRoute;
  readonly offer: NonNullable<CatalogRoute["offer"]>;
  readonly rate: CustomerRate;
}

/**
 * `listed_supply`: the routes with an unexpired billable quote, by model id in byte order. A route past its
 * expiry is not listed, nor one past its quote's eligibility (`Route::quote` answers none then).
 */
export function listedSupply(routes: readonly CatalogRoute[], feeBps: number, nowSec: number, nowMs: number = nowSec * 1000): Map<string, ListedRoute[]> {
  const models = new Map<string, ListedRoute[]>();
  for (const route of routes) {
    if (route.offer === null || route.offer.eligible_until <= nowSec || route.expires <= nowSec) continue;
    const rate = customerRateOf(route.offer.terms, feeBps, nowMs);
    if (rate === null) continue;
    const list = models.get(route.model) ?? [];
    list.push({ route, offer: route.offer, rate });
    models.set(route.model, list);
  }
  return new Map([...models.entries()].sort(([a], [b]) => compareUtf8(a, b)));
}

/** routing.rs `provider_ref` and `supplier_ref`: a route's and its supplier's public pseudonyms. */
export interface PublicRefs {
  providerRef(workspaceId: string, endpointId: string): Promise<string>;
  supplierRef(workspaceId: string): Promise<string>;
}

async function sha256Hex(text: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

export const PUBLIC_REFS: PublicRefs = {
  providerRef: (workspaceId, endpointId) => sha256Hex(`${workspaceId}:${endpointId}`),
  supplierRef: (workspaceId) => sha256Hex(`supplier:${workspaceId}`),
};

/**
 * For each model, each API Gray's confidential entry offers it on only through translation, with the APIs it is
 * translated onto in the order the entry tries them (@gray/snapshot `entryTranslations` of the snapshot's entry view,
 * gray-jobs src/catalog.ts `catalogRoutes`). A model with none is not a key; empty while ENTRY_TRANSLATION is off.
 */
export type CatalogTranslations = ReadonlyMap<string, ReadonlyMap<Protocol, readonly Protocol[]>>;

export interface CatalogInput {
  readonly routes: readonly CatalogRoute[];
  readonly unavailable: readonly UnavailableModel[];
  /** The routes listed while they are down (`CatalogDownRoute`); none when absent. */
  readonly down?: readonly CatalogDownRoute[];
  /** The APIs each model is offered on at the confidential entry through translation (`CatalogTranslations`); none when absent. */
  readonly translations?: CatalogTranslations;
  readonly metadata: ReadonlyMap<string, CatalogMetadata>;
  readonly feeBps: number;
  /** Unix milliseconds. */
  readonly nowMs: number;
  /** The published routes are past their snapshot's lifetime: the catalog lists nothing. */
  readonly expired: boolean;
  /**
   * The /api/v2 catalog: each route's `verification.model_check` (`routeModelCheck`, its public assessment) in place
   * of the v1 model check and weight. Absent: the v1 document, which omits `model_check` when a route has none.
   */
  readonly modelCheck?: CatalogModelCheckV2Input;
  /**
   * Gray's own popularity (Brief 10 T2.1): each listed model's completed requests over the last 7 days, from the hourly
   * usage rollup (gray-jobs `popularityRequests`), and its release time (the reference catalog's `created`, Unix
   * seconds, null when unknown). With it each model carries `popularity_rank` (`popularityRanks`); without it, none.
   */
  readonly popularity?: CatalogPopularity;
  /**
   * First-party official API prices by model id (`snapshot.routing?.officialPrices`, OD-270 Option C).
   * Absent when publication is off or on older callers: fails closed and omits `official_price_anchored_protocols`.
   */
  readonly officialPrices?: ReadonlyMap<string, OfficialReferenceTarget>;
  /**
   * Transiently unavailable snapshot routes (`availabilityDown` or `declining`, excluding `modelCheckHeld` and
   * `stackRouteNamesOnly`) that still anchor the gateway's 1.5x default failover price guard (`modelPriceFloorAnchors`).
   * Never listed as serving supply; consulted only by `officialPriceAnchoredProtocols` so same-API outages fail closed.
   */
  readonly outageAnchors?: readonly CatalogRoute[];
}

interface CatalogAnchorRoute extends ListedRoute {
  readonly live: boolean;
}

function catalogRouteCost(rate: CustomerRate): OfficialReferenceAnchorCost {
  if (billsUnits(rate)) {
    return { meter: "units", cost: Number(rate.media.unit ?? 0n) / 1e6 };
  }
  return {
    meter: "tokens",
    cost: tokenWorkloadCostUsd(
      Number(rate.input),
      Number(rate.output),
      rate.cacheRead === undefined ? null : Number(rate.cacheRead),
      STANDARD_WORKLOAD,
    ),
  };
}

function resolveCatalogOfficialRouteRates(
  listed: ListedRoute,
  feeBps: number,
  nowMs: number,
): OfficialCheckedRouteRates | null {
  if (billsUnits(listed.rate)) return null;
  const activeLc = resolvedTokenRatesAt(listed.offer.terms, nowMs).longContext;
  if (activeLc === null) {
    return { baseRates: [listed.rate] };
  }
  const lcTokens = customerTokenRatesOf(activeLc, feeBps);
  if (lcTokens === null) return null;
  return {
    baseRates: [listed.rate],
    longContextTiers: [
      {
        thresholdInputTokens: activeLc.thresholdInputTokens,
        rate: { ...lcTokens, media: {} },
      },
    ],
  };
}

/**
 * Computes the sorted list of generation APIs (native or translated) for one model where an omitted-default request
 * exceeds the 1.5x cross-protocol failover price guard yet is admitted under official-reference anchoring
 * (`@gray/routing/price-band` `evaluateOfficialReferenceAnchor` / `routeRatesWithinOfficialReference`).
 * Fails closed (`[]`) when `official` is absent, stale (`> 30 days`), a same-API outage route sits within 1.5x,
 * or no live route qualifies across every billed component and long-context tier.
 */
export function officialPriceAnchoredProtocols(input: {
  readonly liveRoutes: readonly ListedRoute[];
  readonly outageRoutes?: readonly ListedRoute[];
  readonly translated?: ReadonlyMap<Protocol, readonly Protocol[]>;
  readonly official: OfficialReferenceTarget | undefined;
  readonly feeBps: number;
  readonly nowMs: number;
}): Protocol[] {
  const { official, feeBps, nowMs } = input;
  const liveRoutes = input.liveRoutes.filter((r) => r.route.model_check_held !== true && r.offer.terms.tier == null);
  if (official === undefined || liveRoutes.length === 0) return [];

  const liveKeys = new Set(liveRoutes.map((r) => `${r.route.endpoint_id}\u0000${r.route.protocol}`));
  const genAnchors: CatalogAnchorRoute[] = [];
  for (const r of liveRoutes) {
    if (isGenerationPriceAnchorProtocol(r.route.protocol)) {
      genAnchors.push({ ...r, live: true });
    }
  }
  for (const r of input.outageRoutes ?? []) {
    if (
      r.route.model_check_held !== true &&
      r.offer.terms.tier == null &&
      isGenerationPriceAnchorProtocol(r.route.protocol) &&
      !liveKeys.has(`${r.route.endpoint_id}\u0000${r.route.protocol}`)
    ) {
      genAnchors.push({ ...r, live: false });
    }
  }
  if (genAnchors.length === 0) return [];

  const globalMinByMeter = new Map<PriceAnchorMeter, number>();
  for (const a of genAnchors) {
    const { meter, cost } = catalogRouteCost(a.rate);
    if (!Number.isFinite(cost) || cost <= 0) continue;
    const prev = globalMinByMeter.get(meter);
    if (prev === undefined || cost < prev) globalMinByMeter.set(meter, cost);
  }
  if (globalMinByMeter.size === 0) return [];

  const allExcludedByGlobalGuard = (candidates: readonly ListedRoute[]): boolean => {
    if (candidates.length === 0) return false;
    for (const c of candidates) {
      const { meter, cost } = catalogRouteCost(c.rate);
      const minCost = globalMinByMeter.get(meter);
      if (minCost === undefined || !exceedsDefaultPriceOverflowGuard(cost, minCost)) {
        return false;
      }
    }
    return true;
  };

  const hasCheaperLiveOtherApi = (candidates: readonly ListedRoute[], clientProtocol: Protocol): boolean => {
    const excludedMinByMeter = new Map<PriceAnchorMeter, number>();
    for (const c of candidates) {
      const { meter, cost } = catalogRouteCost(c.rate);
      if (!Number.isFinite(cost) || cost <= 0) continue;
      const prev = excludedMinByMeter.get(meter);
      if (prev === undefined || cost < prev) excludedMinByMeter.set(meter, cost);
    }
    if (excludedMinByMeter.size === 0) return false;
    const floorAnchorByMeter = new Map<PriceAnchorMeter, number>();
    for (const [meter, minCost] of globalMinByMeter) {
      const excludedMin = excludedMinByMeter.get(meter);
      if (excludedMin !== undefined && exceedsDefaultPriceOverflowGuard(excludedMin, minCost)) {
        floorAnchorByMeter.set(meter, minCost);
      }
    }
    if (floorAnchorByMeter.size === 0) return false;
    let foundOtherLive = false;
    for (const anchor of genAnchors) {
      const { meter, cost } = catalogRouteCost(anchor.rate);
      const minCost = floorAnchorByMeter.get(meter);
      if (minCost === undefined) continue;
      if (!Number.isFinite(cost) || cost <= 0 || exceedsDefaultPriceOverflowGuard(cost, minCost)) continue;
      if (anchor.route.protocol === clientProtocol) return false;
      if (anchor.live) foundOtherLive = true;
    }
    return foundOtherLive;
  };

  const passesOptionC = (
    clientProtocol: Protocol,
    candidates: readonly ListedRoute[],
    isSameApiAnchor: (anchor: CatalogAnchorRoute) => boolean,
  ): boolean => {
    if (!allExcludedByGlobalGuard(candidates)) return false;
    const res = evaluateOfficialReferenceAnchor({
      routes: candidates,
      allAnchors: genAnchors,
      hasCheaperLiveOtherApi: hasCheaperLiveOtherApi(candidates, clientProtocol),
      official,
      workload: STANDARD_WORKLOAD,
      nowMs,
      routeCost: (r) => catalogRouteCost(r.rate),
      anchorCost: (a) => catalogRouteCost(a.rate),
      isSameApiAnchor,
      routeRates: (r) => resolveCatalogOfficialRouteRates(r, feeBps, nowMs),
    });
    return res !== null;
  };

  const nativeByProtocol = new Map<Protocol, ListedRoute[]>();
  for (const r of liveRoutes) {
    const list = nativeByProtocol.get(r.route.protocol);
    if (list) list.push(r);
    else nativeByProtocol.set(r.route.protocol, [r]);
  }

  const anchored = new Set<Protocol>();
  for (const [protocol, candidates] of nativeByProtocol) {
    if (!isGenerationPriceAnchorProtocol(protocol)) continue;
    if (passesOptionC(protocol, candidates, (a) => a.route.protocol === protocol)) {
      anchored.add(protocol);
    }
  }
  if (input.translated !== undefined) {
    for (const [clientProtocol, onto] of input.translated) {
      if (nativeByProtocol.has(clientProtocol) || !isGenerationPriceAnchorProtocol(clientProtocol)) continue;
      const allTargets = liveRoutes.filter((r) => translationTarget(r.route) && onto.includes(r.route.protocol));
      if (!allExcludedByGlobalGuard(allTargets)) continue;
      for (const upstream of onto) {
        const upstreamCandidates = liveRoutes.filter((r) => translationTarget(r.route) && r.route.protocol === upstream);
        if (upstreamCandidates.length === 0) continue;
        if (
          passesOptionC(
            clientProtocol,
            upstreamCandidates,
            (a) => a.route.protocol === clientProtocol || (a.route.protocol === upstream && translationTarget(a.route)),
          )
        ) {
          anchored.add(clientProtocol);
          break;
        }
      }
    }
  }
  return [...anchored].sort(compareUtf8);
}

/** The inputs of `popularity_rank`. */
export interface CatalogPopularity {
  readonly requests: ReadonlyMap<string, number>;
  readonly created: (model: string) => number | null;
}

/**
 * Each of `models`' ordinal rank, 1 the most popular: completed requests descending; a tie, and a model with none, by
 * `created` descending (unknown last), then id in byte order. Only the rank is published, never a count.
 */
export function popularityRanks(models: readonly string[], popularity: CatalogPopularity): Map<string, number> {
  const keyed = models.map((id) => ({ id, requests: popularity.requests.get(id) ?? 0, created: popularity.created(id) ?? -1 }));
  keyed.sort((a, b) => b.requests - a.requests || b.created - a.created || compareUtf8(a.id, b.id));
  return new Map(keyed.map((m, i) => [m.id, i + 1]));
}

const U64_MAX = 18_446_744_073_709_551_615n;

/** `ModelCheck` as serde writes it: counts and times as integers. */
function modelCheckJson(c: CatalogModelCheck): JsonObject {
  const int = (n: number | null) => (n === null ? null : BigInt(n));
  return { status: c.status, routing_weight: c.routing_weight, answers: BigInt(c.answers), unlike: BigInt(c.unlike), threshold: int(c.threshold), recent: c.recent, checked_at_ms: int(c.checked_at_ms) };
}

/**
 * inference.rs `priced_entry`: what a provider entry says from its offer and customer rate: its references, its API, its
 * token prices, its media and per-selector unit prices at the customer rate, and its offer's service region. A route
 * listed now and one listed while down add the rest.
 */
async function pricedEntry(
  refs: PublicRefs,
  workspaceId: string,
  endpointId: string,
  protocol: Protocol,
  terms: CatalogTerms,
  rate: CustomerRate,
  feeBps: number,
  nowMs: number,
): Promise<JsonObject> {
  const effective = tokenRates(rate);
  const pricing: JsonObject = {
    input_microusd_per_million: rate.input,
    output_microusd_per_million: rate.output,
    cache_read_microusd_per_million: effective.cacheRead,
    cache_write_microusd_per_million: effective.cacheWrite,
    cache_write_1h_microusd_per_million: effective.cacheWrite1h,
  };
  const resolvedTerms = resolvedTokenRatesAt(terms, nowMs);
  const activeLc = longContextJsonOf(resolvedTerms.longContext, feeBps);
  if (activeLc !== null) pricing.long_context = activeLc;
  const tiersJson = serviceTiersJsonOf(resolvedTerms.serviceTiers, feeBps);
  if (tiersJson.ok && tiersJson.value !== null) pricing.service_tiers = tiersJson.value;
  const provider: JsonObject = {
    id: await refs.providerRef(workspaceId, endpointId),
    supplier: await refs.supplierRef(workspaceId),
    protocol,
    pricing,
  };
  if (terms.tier != null) provider.tier = terms.tier;
  const media = mediaJson(rate);
  if (Object.keys(media).length > 0) provider.media = media;
  // Image, audio and default unit prices; per-selector unit prices each at the customer rate.
  const unitPrices = customerPrices(terms.media.unit_prices, feeBps);
  if (unitPrices !== null) provider.unit_prices = unitPrices;
  // What a video route charges for reference media beside its unit price.
  const inputUnitPrices = customerPrices(terms.media.input_unit_prices, feeBps);
  if (inputUnitPrices !== null) provider.input_unit_prices = inputUnitPrices;
  const inputVideoSecondPrices = customerPrices(terms.media.input_video_second_prices, feeBps);
  if (inputVideoSecondPrices !== null) provider.input_video_second_prices = inputVideoSecondPrices;
  if (terms.media.input_images_free != null) provider.input_images_free = BigInt(terms.media.input_images_free);
  if (hasTimeWindowsOfferTerms(terms)) {
    // Emit strictly all-in buyer rates (no fee line, percentage, or provider/fee split).
    const rateSets = allOfferTokenRateSets(terms);
    const baseSet = rateSets[0]!;
    const baseRates = customerTokenRatesOf(baseSet, feeBps);
    if (baseRates !== null) {
      const basePricing: JsonObject = pricingJsonOf(baseRates, feeBps);
      const baseLc = longContextJsonOf(baseSet.longContext, feeBps);
      if (baseLc !== null) basePricing.long_context = baseLc;
      provider.base_pricing = basePricing;
    }
    const windowsJson: Json[] = [];
    const windows = terms.time_windows!;
    for (let i = 0; i < windows.length; i++) {
      const w = windows[i]!;
      const wSet = rateSets[i + 1]!;
      const wRates = customerTokenRatesOf(wSet, feeBps);
      if (wRates === null) continue;
      const entry: JsonObject = {
        utc_days: w.utc_days.map((d) => BigInt(d)),
        utc_start_minute: BigInt(w.utc_start_minute),
        utc_end_minute: BigInt(w.utc_end_minute),
        ...pricingJsonOf(wRates, feeBps),
      };
      const wLc = longContextJsonOf(wSet.longContext, feeBps);
      if (wLc !== null) entry.long_context = wLc;
      windowsJson.push(entry);
    }
    if (windowsJson.length > 0) provider.time_windows = windowsJson;
  }
  if (terms.service_region !== null) provider.service_region = terms.service_region;
  return provider;
}

/** Client ids as the catalog names them: `{ id, name }` by id in byte order (@gray/client-apps `label`). */
function clientsJson(ids: readonly string[]): Json[] {
  return [...ids].sort(compareUtf8).map((id) => ({ id, name: clientLabel(id) }));
}

/**
 * `public_catalog`: the catalog document, as JSON whose integers are bigint (serde's `Value`; write it with
 * @gray/json's `toJsonString`, which orders keys as the server does).
 */
export async function publicCatalog(input: CatalogInput, refs: PublicRefs = PUBLIC_REFS): Promise<Json> {
  if (input.expired) return { models: [], unavailable: [] };
  const nowSec = Math.floor(input.nowMs / 1000);
  const listed = listedSupply(input.routes, input.feeBps, nowSec, input.nowMs);
  const outageByModel =
    input.outageAnchors !== undefined && input.outageAnchors.length > 0
      ? listedSupply(input.outageAnchors, input.feeBps, nowSec, input.nowMs)
      : undefined;
  const since = Math.max(0, input.nowMs - UNAVAILABLE_WINDOW_MS);
  const unavailable: Json[] = input.unavailable
    .filter((u) => !listed.has(u.id) && u.since_ms >= since)
    .map((u) => ({ id: u.id, protocols: [...u.protocols], reasons: [...u.reasons], since_ms: BigInt(u.since_ms) }));
  const models: Json[] = [];
  for (const [id, routes] of listed) {
    const protocols = new Set<string>();
    const teams = new Set<string>();
    let [minInput, minOutput, maxInput, maxOutput] = [U64_MAX, U64_MAX, 0n, 0n];
    let [minCacheRead, minCacheWrite, maxCacheRead, maxCacheWrite] = [U64_MAX, U64_MAX, 0n, 0n];
    let [minCacheWrite1h, maxCacheWrite1h] = [U64_MAX, 0n];
    const min = (a: bigint, b: bigint) => (a < b ? a : b);
    const max = (a: bigint, b: bigint) => (a > b ? a : b);
    const standardRoutes = routes.filter(({ offer }) => offer.terms.tier == null);
    const summaryRoutes = standardRoutes.length > 0 ? standardRoutes : routes;
    for (const { rate } of summaryRoutes) {
      minInput = min(minInput, rate.input);
      minOutput = min(minOutput, rate.output);
      maxInput = max(maxInput, rate.input);
      maxOutput = max(maxOutput, rate.output);
      const effective = tokenRates(rate);
      minCacheRead = min(minCacheRead, effective.cacheRead);
      minCacheWrite = min(minCacheWrite, effective.cacheWrite);
      maxCacheRead = max(maxCacheRead, effective.cacheRead);
      maxCacheWrite = max(maxCacheWrite, effective.cacheWrite);
      minCacheWrite1h = min(minCacheWrite1h, effective.cacheWrite1h);
      maxCacheWrite1h = max(maxCacheWrite1h, effective.cacheWrite1h);
    }
    const providers: Json[] = [];
    for (const { route, offer, rate } of routes) {
      protocols.add(route.protocol);
      teams.add(route.workspace_id);
      const provider = await pricedEntry(refs, route.workspace_id, route.endpoint_id, route.protocol, offer.terms, rate, input.feeBps, input.nowMs);
      const v2 = input.modelCheck;
      provider.verification =
        route.confidential === true
          ? route.verification_status === "passed"
            ? { status: "passed", compatibility: "passed", behavior: "not_checked", behavioral_score: null, expires_at_ms: BigInt(Math.min(route.expires, offer.eligible_until)) * 1000n }
            : // A confidential route before its first daily check (or a non-stack relay): not checked yet.
              { status: "not_checked", compatibility: "not_checked", behavior: "not_checked", behavioral_score: null, expires_at_ms: BigInt(Math.min(route.expires, offer.eligible_until)) * 1000n }
          : {
              status: "passed",
              compatibility: "passed",
              behavior: "advisory",
              // v2: no retired ModelTrace weight, whatever the route carries (a pre-M1 snapshot's).
              behavioral_score: v2 !== undefined ? null : route.behavioral_score,
              expires_at_ms: BigInt(Math.min(route.expires, offer.eligible_until)) * 1000n,
              // v1: what ModelTrace found, on a chat API it probes, omitted when a route has none.
              ...(v2 !== undefined || route.model_check == null ? {} : { model_check: modelCheckJson(route.model_check) }),
            };
      if (v2 !== undefined) (provider.verification as JsonObject).model_check = modelCheckV2Json(routeModelCheck(v2, route, input.nowMs));
      // A lane relay's route by its name; `confidential` below is the earlier one, kept for the Gray Client releases that read only it.
      if (route.confidential === true) provider.relay = true;
      // Only a confidential route says so: a main-lane provider's document is the server's.
      if (route.confidential === true) provider.confidential = true;
      if (route.attested_upstream === true) provider.attested_upstream = true;
      provider.capabilities = [...route.capabilities];
      // Providers on Gray are always anonymous (owner, 2026-12-22): never emit `provider.name`.
      // The clients a restricted route serves, by id and name (Brief 10 T2.3): which ones, never why.
      if (route.accepted_clients !== undefined && route.accepted_clients.length > 0) provider.accepted_clients = clientsJson(route.accepted_clients);
      providers.push(provider);
    }
    // The model's routes listed while down (docs/provider-uptime.md "Rows kept while down"): at their offer's price
    // while it lasts, marked unavailable, with no check passed and nothing proved, after the routes listed now, by
    // provider reference and API in byte order. They are no provider, API or price of the model's: those say what a
    // buyer can be served at now.
    const serving = new Set(routes.map(({ route }) => `${route.endpoint_id}\u0000${route.protocol}`));
    const down: [string, string, JsonObject][] = [];
    for (const d of input.down ?? []) {
      if (d.model !== id || serving.has(`${d.endpoint_id}\u0000${d.protocol}`) || d.offer.eligible_until <= nowSec) continue;
      const rate = customerRateOf(d.offer.terms, input.feeBps, input.nowMs);
      if (rate === null) continue;
      const provider = await pricedEntry(refs, d.workspace_id, d.endpoint_id, d.protocol, d.offer.terms, rate, input.feeBps, input.nowMs);
      provider.available = false;
      const expires = BigInt(d.offer.eligible_until) * 1000n;
      provider.verification =
        d.confidential === true
          ? d.verification_status === "not_passed"
            ? { status: "not_passed", compatibility: "not_passed", behavior: "not_checked", behavioral_score: null, expires_at_ms: expires }
            : { status: "not_checked", compatibility: "not_checked", behavior: "not_checked", behavioral_score: null, expires_at_ms: expires }
          : { status: "not_passed", compatibility: "not_passed", behavior: "not_checked", behavioral_score: null, expires_at_ms: expires };
      if (d.confidential === true) provider.relay = true;
      if (input.modelCheck !== undefined) (provider.verification as JsonObject).model_check = modelCheckV2Json(routeModelCheck(input.modelCheck, d, input.nowMs));
      if (d.confidential === true) provider.confidential = true;
      provider.capabilities = [];
      down.push([provider.id as string, d.protocol, provider]);
    }
    down.sort(([a, p], [b, q]) => compareUtf8(a, b) || compareUtf8(p, q));
    for (const [, , provider] of down) providers.push(provider);
    const model: JsonObject = {
      id,
      protocols: [...protocols].sort(compareUtf8),
      provider_count: BigInt(teams.size),
      available: true,
      pricing: {
        input_microusd_per_million: minInput,
        output_microusd_per_million: minOutput,
        max_input_microusd_per_million: maxInput,
        max_output_microusd_per_million: maxOutput,
        cache_read_microusd_per_million: minCacheRead,
        cache_write_microusd_per_million: minCacheWrite,
        cache_write_1h_microusd_per_million: minCacheWrite1h,
        max_cache_read_microusd_per_million: maxCacheRead,
        max_cache_write_microusd_per_million: maxCacheWrite,
        max_cache_write_1h_microusd_per_million: maxCacheWrite1h,
      },
      providers,
    };
    // Three states (Brief 10 T2.3): a model every route of which serves named clients only is client-only, with the
    // clients it serves; one unrestricted route makes it generally available. Unavailable models are `unavailable[]`.
    if (routes.every(({ route }) => (route.accepted_clients?.length ?? 0) > 0)) {
      model.client_only = true;
      model.supported_clients = clientsJson([...new Set(routes.flatMap(({ route }) => route.accepted_clients ?? []))]);
    }
    const metadata = input.metadata.get(id);
    if (metadata !== undefined) model.metadata = metadata;
    // The APIs the confidential entry offers the model on only by translating onto its providers' APIs. Absent without
    // one, so a document with none is the server's, which has no confidential entry.
    const translated = input.translations?.get(id);
    if (translated !== undefined && translated.size > 0) model.translated = [...translated].map(([protocol, onto]) => ({ protocol, onto: [...onto] }));
    const anchored = officialPriceAnchoredProtocols({
      liveRoutes: routes,
      outageRoutes: outageByModel?.get(id),
      translated,
      official: input.officialPrices?.get(id),
      feeBps: input.feeBps,
      nowMs: input.nowMs,
    });
    if (anchored.length > 0) model.official_price_anchored_protocols = anchored;
    models.push(model);
  }
  if (input.popularity !== undefined) {
    const ranks = popularityRanks(
      models.map((m) => (m as JsonObject).id as string),
      input.popularity,
    );
    for (const m of models) (m as JsonObject).popularity_rank = BigInt(ranks.get((m as JsonObject).id as string)!);
  }
  return { models, unavailable };
}

export interface CatalogChangesAtOptions {
  readonly outageAnchors?: readonly CatalogRoute[];
  readonly officialPrices?: ReadonlyMap<string, OfficialReferenceTarget>;
}

/**
 * The first time (Unix milliseconds) after `nowMs` at which {@link publicCatalog} of `routes`, `unavailable` and `down`
 * can list differently, all else held: a route leaves the listing once `floor(now / 1000)` reaches the earlier of
 * its expiry and its quote's eligibility (`listedSupply`), so at that second's first millisecond, and a route listed
 * while down once it reaches its offer's `eligible_until`; an unavailable
 * model leaves it once `now - UNAVAILABLE_WINDOW_MS` passes its `since_ms`, so one millisecond after
 * `since_ms + UNAVAILABLE_WINDOW_MS`; an official reference price crosses its 30-day freshness window one millisecond
 * after `asOfMs + OFFICIAL_PRICE_MAX_AGE_MS`. Nothing else in the listing moves with the clock (whether it is `expired`
 * is the caller's). Infinity when nothing listed can leave. Whoever holds a rendered catalog may answer it until
 * then (gray-jobs ConfigDO `catalog`).
 */
export function catalogChangesAt(
  routes: readonly CatalogRoute[],
  unavailable: readonly UnavailableModel[],
  nowMs: number,
  down: readonly CatalogDownRoute[] = [],
  options?: CatalogChangesAtOptions,
): number {
  let at = Number.POSITIVE_INFINITY;
  for (const route of routes) {
    if (route.offer === null) continue;
    const end = Math.min(route.expires, route.offer.eligible_until) * 1000;
    if (end > nowMs) {
      at = Math.min(at, end);
      const transition = nextTimeWindowTransitionMs(route.offer.terms.time_windows, nowMs);
      if (transition < end) at = Math.min(at, transition);
    }
  }
  for (const u of unavailable) {
    const end = u.since_ms + UNAVAILABLE_WINDOW_MS + 1;
    if (end > nowMs) at = Math.min(at, end);
  }
  for (const d of down) {
    const end = d.offer.eligible_until * 1000;
    if (end > nowMs) {
      at = Math.min(at, end);
      const transition = nextTimeWindowTransitionMs(d.offer.terms.time_windows, nowMs);
      if (transition < end) at = Math.min(at, transition);
    }
  }
  for (const route of options?.outageAnchors ?? []) {
    if (route.offer === null) continue;
    const end = Math.min(route.expires, route.offer.eligible_until) * 1000;
    if (end > nowMs) {
      at = Math.min(at, end);
      const transition = nextTimeWindowTransitionMs(route.offer.terms.time_windows, nowMs);
      if (transition < end) at = Math.min(at, transition);
    }
  }
  if (options?.officialPrices !== undefined) {
    for (const official of options.officialPrices.values()) {
      if (!Number.isFinite(official.asOfMs) || official.asOfMs <= 0) continue;
      const expiresAt = official.asOfMs + OFFICIAL_PRICE_MAX_AGE_MS + 1;
      if (expiresAt > nowMs) at = Math.min(at, expiresAt);
      const becomesFreshAt = official.asOfMs - OFFICIAL_PRICE_MAX_FUTURE_SKEW_MS;
      if (becomesFreshAt > nowMs) at = Math.min(at, becomesFreshAt);
    }
  }
  return at;
}

/** A model's last listing, as kept in catalog_model_presence. */
export interface Seen {
  protocols: string[];
  last_listed_ms: number;
  listed: boolean;
}

/**
 * The presence history of `CatalogState::observe`, as one object keeps it between refreshes: the models
 * listed now, and each model listed within the window that is not, with the protocols it had and when it
 * was last seen listed. `store` persists it (catalog_model_presence); `load` reads it after a restart.
 */
export class Presence {
  private loaded = false;
  private readonly models = new Map<string, Seen>();
  private persistedMs = 0;
  private dirty = false;

  async observe(
    listed: ReadonlyMap<string, readonly string[]>,
    nowMs: number,
    store: { load(cutoffMs: number): Promise<Map<string, { protocols: string[]; last_listed_ms: number }>>; save(models: ReadonlyMap<string, Seen>, cutoffMs: number): Promise<void> },
  ): Promise<[string, string[], number][]> {
    const cutoff = Math.max(0, nowMs - UNAVAILABLE_WINDOW_MS);
    if (!this.loaded) {
      try {
        for (const [model, seen] of await store.load(cutoff)) if (!this.models.has(model)) this.models.set(model, { ...seen, listed: false });
        this.loaded = true;
      } catch {
        // Read again on the next refresh.
      }
    }
    for (const [model, protocols] of listed) {
      const seen = this.models.get(model);
      const sorted = [...protocols].sort(compareUtf8);
      if (seen !== undefined) {
        this.dirty ||= !seen.listed || seen.protocols.join("\u0000") !== sorted.join("\u0000");
        seen.listed = true;
        seen.protocols = sorted;
        seen.last_listed_ms = nowMs;
      } else {
        this.dirty = true;
        this.models.set(model, { protocols: sorted, last_listed_ms: nowMs, listed: true });
      }
    }
    for (const [model, seen] of this.models) {
      if (seen.listed && !listed.has(model)) {
        seen.listed = false;
        this.dirty = true;
      }
    }
    for (const [model, seen] of [...this.models]) if (!seen.listed && seen.last_listed_ms < cutoff) this.models.delete(model);
    if (this.loaded && (this.dirty || nowMs - this.persistedMs >= PRESENCE_HEARTBEAT_MS)) {
      try {
        await store.save(new Map([...this.models.entries()].sort(([a], [b]) => compareUtf8(a, b))), cutoff);
        this.dirty = false;
        this.persistedMs = nowMs;
      } catch {
        this.dirty = true;
      }
    }
    return [...this.models.entries()]
      .sort(([a], [b]) => compareUtf8(a, b))
      .filter(([, seen]) => !seen.listed)
      .map(([model, seen]) => [model, [...seen.protocols], seen.last_listed_ms]);
  }
}
