import { HOSTED_TOOL_NAMES, SERVICE_TIER_NAMES, isGeneration, isProtocol, type HostedToolName, type Protocol, type ServiceTierName } from "@gray/protocol";
export { isProtocol };
import { parsePlain } from "@gray/json";
import { mappingFingerprint, type ProviderEndpoint, type VerificationRecord } from "./control.ts";
import type { ProbeCost } from "./evidence.ts";
import { MAX_LONG_CONTEXT_THRESHOLD, MIN_LONG_CONTEXT_THRESHOLD } from "./long-context-bounds.ts";
import {
  activeTimeWindowIndex,
  allOfferRateSets,
  hasTimeWindowsOfferTerms,
  nextTimeWindowTransitionMs,
  resolveOfferTermsAt,
  validateOfferTimeWindows,
  type OfferRateSet,
  type OfferTimeWindow,
  type ResolvedOfferTerms,
} from "./time-windows.ts";
export {
  activeTimeWindowIndex,
  allOfferRateSets,
  hasTimeWindowsOfferTerms,
  nextTimeWindowTransitionMs,
  resolveOfferTermsAt,
  validateOfferTimeWindows,
  type OfferRateSet,
  type OfferTimeWindow,
  type ResolvedOfferTerms,
};

/**
 * Approved supplier offers (crates/gray-gateway/src/provider_offers.rs): the stored records, the
 * rules an offer is read back under (`validate_terms`), whether it still prices the endpoint as it
 * is (`binding_holds`, `validate_record_binding`), and whether a current passing verification
 * covers it (`current_pass`, `meter_shown`). `active_offers` ties them together in
 * snapshot.ts.
 */

export const MAX_PRICE_MICROUSD_PER_MILLION = 1_000_000_000_000;

export function offerKey(endpointId: string, model: string, protocol: Protocol): string {
  return `${endpointId}\u0000${model}\u0000${protocol}`;
}
/** A unit price may reach $100 a unit (MAX_UNIT_PRICE_MICROUSD_PER_MILLION). */
export const MAX_UNIT_PRICE_MICROUSD_PER_MILLION = 100_000_000_000_000;
/** A per-call hosted tool price may reach $100 per call (in micro-USD). */
export const MAX_TOOL_PRICE_MICROUSD = 100_000_000;
/** Composite input-media billing units on `open_ai_videos` (Video Protocol v2.5) and `open_ai_image_edits` (`input_images` only), priced in micro-USD per unit (image or input second). */
export const INPUT_MEDIA_PRICE_KINDS = ["input_images", "input_video_seconds", "input_audio_seconds"] as const;
export type InputMediaPriceKind = (typeof INPUT_MEDIA_PRICE_KINDS)[number];
/** Input-media billing units permitted on `open_ai_image_edits`. */
export const IMAGE_EDIT_INPUT_MEDIA_PRICE_KINDS = ["input_images"] as const;

/** Input-media surcharge keys allowed on `p` (`open_ai_videos`: all 3; `open_ai_image_edits`: `input_images` only; all others: none). */
export function allowedInputMediaPriceKinds(p: Protocol): readonly InputMediaPriceKind[] {
  if (p === "open_ai_videos") return INPUT_MEDIA_PRICE_KINDS;
  if (p === "open_ai_image_edits") return IMAGE_EDIT_INPUT_MEDIA_PRICE_KINDS;
  return [];
}
/** A per-unit input-media surcharge may reach $100 per image or input second (in micro-USD). */
export const MAX_INPUT_MEDIA_PRICE_MICROUSD = 100_000_000;
export type OfferInputUnitPrices = Readonly<Partial<Record<InputMediaPriceKind, number>>>;
/** The output resolutions an offer may price a second of reference video at (`input_video_second_prices`). */
export const INPUT_VIDEO_PRICE_RESOLUTIONS = ["480p", "540p", "720p", "768p", "1080p", "2k", "4k"] as const;
export type InputVideoPriceResolution = (typeof INPUT_VIDEO_PRICE_RESOLUTIONS)[number];
/** Micro-USD per second of reference video, by the resolution of the video made. */
export type OfferInputVideoSecondPrices = Readonly<Partial<Record<InputVideoPriceResolution, number>>>;
/** The most images of a request an offer may take without charge: a request carries at most nine. */
export const MAX_INPUT_IMAGES_FREE = 9;
/** Explicit opt-in pricing rule versions on `open_ai_videos` (`"2.5"` enables strict v2.5 resolution/modality matching). */
export const VIDEO_PRICING_VERSIONS = ["2.5"] as const;
export type VideoPricingVersion = (typeof VIDEO_PRICING_VERSIONS)[number];
export { MAX_LONG_CONTEXT_THRESHOLD, MIN_LONG_CONTEXT_THRESHOLD } from "./long-context-bounds.ts";
/**
 * The service tiers an offer may price and the hosted tools it may price per call: the gateway's own lists
 * (@gray/protocol pricing-features.ts), which decide what an answer is billed for.
 */
export { HOSTED_TOOL_NAMES, SERVICE_TIER_NAMES, type HostedToolName, type ServiceTierName } from "@gray/protocol";
export const MAX_UNIT_PRICES = 32;
export const MAX_CONCURRENCY = 100_000;
/** 9999-12-31T23:59:59Z, the latest end date an offer may set (LATEST_END_DATE). */
export const LATEST_END_DATE = 253_402_300_799;
/** Provider-declared service regions (SERVICE_REGIONS). */
export const SERVICE_REGIONS = [
  "US East",
  "US West",
  "Canada",
  "Brazil",
  "Germany",
  "France",
  "Netherlands",
  "United Kingdom",
  "Singapore",
  "Japan",
  "South Korea",
  "Hong Kong",
  "India",
  "Australia",
  "United Arab Emirates",
  "South Africa",
] as const;

/** `region_slug`: a service region as a route's tag writes it, lower case with spaces as `-` (`US East` is `us-east`). */
export function regionSlug(region: string): string {
  return region.toLowerCase().replaceAll(" ", "-");
}

/**
 * The quantization levels an offer may state (`QUANTIZATION_LEVELS`), OpenRouter's documented ones
 * (openrouter.ai/docs/guides/routing/provider-selection, "Quantization Levels", read 2026-11-16): customers filter
 * and compare by them, so the list is fixed. `unknown` is theirs for "not stated": a draft that says it is saved
 * without the term.
 */
export const QUANTIZATION_LEVELS = ["int4", "int8", "fp4", "mxfp4", "nvfp4", "fp6", "fp8", "mxfp8", "fp16", "bf16", "fp32", "unknown"] as const;

/** `valid_tier`: `[a-z0-9][a-z0-9.-]{0,31}`, and neither a quantization level nor a service region's slug, which stand beside it in a tag. */
export function validTier(tier: string): boolean {
  return /^[a-z0-9][a-z0-9.-]{0,31}$/.test(tier) && !(QUANTIZATION_LEVELS as readonly string[]).includes(tier) && !SERVICE_REGIONS.some((r) => regionSlug(r) === tier);
}

/** `validate_terms`' rule for the two variant terms: unset, or a listed level and a valid tier name. */
export function variantTermsValid(t: { readonly quantization?: string | null; readonly tier?: string | null }): boolean {
  return (t.quantization == null || (QUANTIZATION_LEVELS as readonly string[]).includes(t.quantization)) && (t.tier == null || validTier(t.tier));
}

/** `RouteTag`: what names a public supplier's route beside its model, `handle[/quantization][/region][/tier]` (`lithos/fp8/turbo`). */
export interface RouteTag {
  readonly handle: string;
  readonly quantization: string | null;
  readonly region: string | null;
  readonly tier: string | null;
}

/**
 * `route_tag`: the tag of a route whose supplier workspace registered `handle`, from its active offer's terms; none
 * for a workspace without a handle, which stays anonymous, and never one for a lane relay.
 */
export function routeTag(handle: string | null, laneRelay: boolean, terms: Pick<OfferTerms, "quantization" | "service_region" | "tier"> | null): RouteTag | null {
  if (handle === null || laneRelay) return null;
  const quantization = terms?.quantization ?? null;
  return {
    handle,
    quantization: quantization === "unknown" ? null : quantization,
    region: terms?.service_region == null ? null : regionSlug(terms.service_region),
    tier: terms?.tier ?? null,
  };
}

/** `RouteTag::text`: the tag as a customer writes it (`lithos/fp8/us-east/turbo`). */
export function tagText(tag: RouteTag): string {
  return [tag.handle, tag.quantization, tag.region, tag.tier].filter((part) => part !== null).join("/");
}

export interface ProviderLimits {
  readonly requests_per_minute: number | null;
  readonly tokens_per_minute: number | null;
  readonly shared_group: string | null;
  readonly shared_max_concurrency: number | null;
}

export interface OfferMediaTerms {
  readonly image_input_microusd_per_million: number | null;
  readonly audio_input_microusd_per_million: number | null;
  readonly image_output_microusd_per_million: number | null;
  readonly audio_output_microusd_per_million: number | null;
  readonly unit_prices: Readonly<Record<string, number>>;
  /** Optional additive input-media surcharges on `open_ai_videos` (all kinds) or unit-priced `open_ai_image_edits` (`input_images` only), in micro-USD per unit; omitted when unset. */
  readonly input_unit_prices?: OfferInputUnitPrices | null;
  /** Optional opt-in video pricing version (`"2.5"` enables strict v2.5 `size<->resolution` & modality matching); omitted on v2.4 offers. */
  readonly pricing_version?: VideoPricingVersion | null;
  /** What a second of reference video costs at each output resolution; with it, `input_unit_prices.input_video_seconds` is the price of a request that names no resolution or size. */
  readonly input_video_second_prices?: OfferInputVideoSecondPrices | null;
  /** How many reference images of a request are free, before `input_unit_prices.input_images` applies. */
  readonly input_images_free?: number | null;
}

/** Long-context token rates applied to the whole request when billed input tokens exceed `threshold_input_tokens`. */
export interface OfferLongContextTerms {
  readonly threshold_input_tokens: number;
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
}

/** Explicit token rates for an accelerated service tier (`fast` or `priority`), with optional long-context rates. */
export interface OfferServiceTierTerms {
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
  readonly long_context?: OfferLongContextTerms | null;
}

export type OfferServiceTiers = Readonly<Partial<Record<ServiceTierName, OfferServiceTierTerms>>>;
export type OfferToolPrices = Readonly<Partial<Record<HostedToolName, number>>>;

export interface OfferTerms {
  readonly endpoint_id: string;
  readonly credential_generation: number;
  readonly config_fingerprint: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly mapping_fingerprint: string | null;
  readonly service_region: string | null;
  /**
   * The quantization the provider states (`QUANTIZATION_LEVELS`) and its own name of this variant (`validTier`).
   * Absent when not set, as serde leaves them out, so an offer saved before them is the same object, and the same
   * snapshot bytes, as before.
   */
  readonly quantization?: string | null;
  readonly tier?: string | null;
  readonly max_concurrency: number;
  readonly limits: ProviderLimits | null;
  readonly input_microusd_per_million: number;
  readonly output_microusd_per_million: number;
  readonly cache_read_microusd_per_million: number | null;
  readonly cache_write_microusd_per_million: number | null;
  readonly cache_write_1h_microusd_per_million: number | null;
  readonly media: OfferMediaTerms;
  /** Optional long-context tiered token rates; absent when not set. */
  readonly long_context?: OfferLongContextTerms | null;
  /** Optional accelerated service-tier rate tables (`fast`, `priority`); absent when not set. */
  readonly service_tiers?: OfferServiceTiers | null;
  /** Optional per-call hosted tool prices (micro-USD per call); absent when not set. */
  readonly tool_prices?: OfferToolPrices | null;
  /** Optional UTC weekly time-of-day token rate windows (generation protocols only, mutually exclusive with `service_tiers`); absent when not set. */
  readonly time_windows?: readonly OfferTimeWindow[] | null;
  readonly currency: string;
  readonly valid_until: number | null;
}

export type OfferStatus = "draft" | "submitted" | "approved" | "rejected" | "withdrawn" | "suspended";

export interface OfferVersion {
  readonly offer_id: string;
  readonly version: number;
  readonly workspace_id: string;
  readonly owner_user_id: string;
  readonly terms: OfferTerms;
  readonly status: OfferStatus;
}

/** provider_offers::ActiveOffer: the caller must expire it by `eligible_until` (Unix seconds). */
export interface ActiveOffer {
  readonly offer_id: string;
  readonly version: number;
  readonly terms: OfferTerms;
  readonly eligible_until: number;
}

export class OfferError extends Error {
  constructor(what: string) {
    super(what);
    this.name = "OfferError";
  }
}

type Obj = Record<string, unknown>;

function strict(v: unknown, what: string, fields: readonly string[]): Obj {
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new OfferError(`${what} must be an object`);
  // `#[serde(deny_unknown_fields)]`.
  for (const k of Object.keys(v)) if (!fields.includes(k)) throw new OfferError(`${what} has an unknown field ${k}`);
  return v as Obj;
}

const int = (v: unknown, what: string, min: number, max: number): number => {
  if (typeof v !== "number" || !Number.isSafeInteger(v) || v < min || v > max) throw new OfferError(`${what} is not an integer in range`);
  return v;
};
const optInt = (v: unknown, what: string, min: number, max: number): number | null => (v === undefined || v === null ? null : int(v, what, min, max));
const optStr = (v: unknown, what: string): string | null => {
  if (v === undefined || v === null) return null;
  if (typeof v !== "string") throw new OfferError(`${what} must be a string`);
  return v;
};
const str = (v: unknown, what: string): string => {
  if (typeof v !== "string") throw new OfferError(`${what} must be a string`);
  return v;
};

const U32 = 4_294_967_295;
const I64_MIN = Number.MIN_SAFE_INTEGER;
const I64_MAX = Number.MAX_SAFE_INTEGER;

function parseLimits(v: unknown): ProviderLimits | null {
  if (v === undefined || v === null) return null;
  const o = strict(v, "terms.limits", ["requests_per_minute", "tokens_per_minute", "shared_group", "shared_max_concurrency"]);
  return {
    requests_per_minute: optInt(o.requests_per_minute, "limits.requests_per_minute", 0, U32),
    tokens_per_minute: optInt(o.tokens_per_minute, "limits.tokens_per_minute", 0, I64_MAX),
    shared_group: optStr(o.shared_group, "limits.shared_group"),
    shared_max_concurrency: optInt(o.shared_max_concurrency, "limits.shared_max_concurrency", 0, U32),
  };
}

function parseInputUnitPrices(v: unknown): OfferInputUnitPrices | undefined {
  if (v === undefined || v === null) return undefined;
  const o = strict(v, "media.input_unit_prices", INPUT_MEDIA_PRICE_KINDS);
  const out: Partial<Record<InputMediaPriceKind, number>> = {};
  for (const name of INPUT_MEDIA_PRICE_KINDS) {
    const raw = o[name];
    if (raw === undefined || raw === null) continue;
    out[name] = int(raw, `media.input_unit_prices.${name}`, I64_MIN, I64_MAX);
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function parseInputVideoSecondPrices(v: unknown): OfferInputVideoSecondPrices | undefined {
  if (v === undefined || v === null) return undefined;
  const o = strict(v, "media.input_video_second_prices", INPUT_VIDEO_PRICE_RESOLUTIONS);
  const out: Partial<Record<InputVideoPriceResolution, number>> = {};
  for (const name of INPUT_VIDEO_PRICE_RESOLUTIONS) {
    const raw = o[name];
    if (raw === undefined || raw === null) continue;
    out[name] = int(raw, `media.input_video_second_prices.${name}`, I64_MIN, I64_MAX);
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function parsePricingVersion(v: unknown): VideoPricingVersion | undefined {
  if (v === undefined || v === null) return undefined;
  if (v === "2.5") return "2.5";
  throw new OfferError("media.pricing_version must be \"2.5\"");
}

function parseMedia(v: unknown): OfferMediaTerms {
  const o =
    v === undefined
      ? {}
      : strict(v, "terms.media", [
          "image_input_microusd_per_million",
          "audio_input_microusd_per_million",
          "image_output_microusd_per_million",
          "audio_output_microusd_per_million",
          "unit_prices",
          "input_unit_prices",
          "pricing_version",
          "input_video_second_prices",
          "input_images_free",
        ]);
  const units: Record<string, number> = {};
  if (o.unit_prices !== undefined) {
    if (o.unit_prices === null || typeof o.unit_prices !== "object" || Array.isArray(o.unit_prices)) throw new OfferError("media.unit_prices must be an object");
    for (const [k, p] of Object.entries(o.unit_prices)) units[k] = int(p, `media.unit_prices.${k}`, I64_MIN, I64_MAX);
  }
  const inputUnits = parseInputUnitPrices(o.input_unit_prices);
  const pricingVersion = parsePricingVersion(o.pricing_version);
  const videoSeconds = parseInputVideoSecondPrices(o.input_video_second_prices);
  const imagesFree = optInt(o.input_images_free, "media.input_images_free", I64_MIN, I64_MAX);
  return {
    image_input_microusd_per_million: optInt(o.image_input_microusd_per_million, "media.image_input", I64_MIN, I64_MAX),
    audio_input_microusd_per_million: optInt(o.audio_input_microusd_per_million, "media.audio_input", I64_MIN, I64_MAX),
    image_output_microusd_per_million: optInt(o.image_output_microusd_per_million, "media.image_output", I64_MIN, I64_MAX),
    audio_output_microusd_per_million: optInt(o.audio_output_microusd_per_million, "media.audio_output", I64_MIN, I64_MAX),
    unit_prices: units,
    ...(inputUnits === undefined ? {} : { input_unit_prices: inputUnits }),
    ...(pricingVersion === undefined ? {} : { pricing_version: pricingVersion }),
    ...(videoSeconds === undefined ? {} : { input_video_second_prices: videoSeconds }),
    ...(imagesFree === null ? {} : { input_images_free: imagesFree }),
  };
}

const LONG_CONTEXT_FIELDS = [
  "threshold_input_tokens",
  "input_microusd_per_million",
  "output_microusd_per_million",
  "cache_read_microusd_per_million",
  "cache_write_microusd_per_million",
  "cache_write_1h_microusd_per_million",
];

const SERVICE_TIER_FIELDS = [
  "input_microusd_per_million",
  "output_microusd_per_million",
  "cache_read_microusd_per_million",
  "cache_write_microusd_per_million",
  "cache_write_1h_microusd_per_million",
  "long_context",
];

const TIME_WINDOW_FIELDS = [
  "utc_days",
  "utc_start_minute",
  "utc_end_minute",
  "input_microusd_per_million",
  "output_microusd_per_million",
  "cache_read_microusd_per_million",
  "cache_write_microusd_per_million",
  "cache_write_1h_microusd_per_million",
  "long_context",
];

function parseLongContext(v: unknown, what: string): OfferLongContextTerms | null {
  if (v === undefined || v === null) return null;
  const o = strict(v, what, LONG_CONTEXT_FIELDS);
  return {
    threshold_input_tokens: int(o.threshold_input_tokens, `${what}.threshold_input_tokens`, 0, I64_MAX),
    input_microusd_per_million: int(o.input_microusd_per_million, `${what}.input`, I64_MIN, I64_MAX),
    output_microusd_per_million: int(o.output_microusd_per_million, `${what}.output`, I64_MIN, I64_MAX),
    cache_read_microusd_per_million: optInt(o.cache_read_microusd_per_million, `${what}.cache_read`, I64_MIN, I64_MAX),
    cache_write_microusd_per_million: optInt(o.cache_write_microusd_per_million, `${what}.cache_write`, I64_MIN, I64_MAX),
    cache_write_1h_microusd_per_million: optInt(o.cache_write_1h_microusd_per_million, `${what}.cache_write_1h`, I64_MIN, I64_MAX),
  };
}

function parseServiceTiers(v: unknown): OfferServiceTiers | undefined {
  if (v === undefined || v === null) return undefined;
  const o = strict(v, "terms.service_tiers", SERVICE_TIER_NAMES);
  const out: Partial<Record<ServiceTierName, OfferServiceTierTerms>> = {};
  for (const name of SERVICE_TIER_NAMES) {
    const raw = o[name];
    if (raw === undefined || raw === null) continue;
    const t = strict(raw, `terms.service_tiers.${name}`, SERVICE_TIER_FIELDS);
    const lc = parseLongContext(t.long_context, `terms.service_tiers.${name}.long_context`);
    out[name] = {
      input_microusd_per_million: int(t.input_microusd_per_million, `terms.service_tiers.${name}.input`, I64_MIN, I64_MAX),
      output_microusd_per_million: int(t.output_microusd_per_million, `terms.service_tiers.${name}.output`, I64_MIN, I64_MAX),
      cache_read_microusd_per_million: optInt(t.cache_read_microusd_per_million, `terms.service_tiers.${name}.cache_read`, I64_MIN, I64_MAX),
      cache_write_microusd_per_million: optInt(t.cache_write_microusd_per_million, `terms.service_tiers.${name}.cache_write`, I64_MIN, I64_MAX),
      cache_write_1h_microusd_per_million: optInt(t.cache_write_1h_microusd_per_million, `terms.service_tiers.${name}.cache_write_1h`, I64_MIN, I64_MAX),
      ...(lc === null ? {} : { long_context: lc }),
    };
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function parseToolPrices(v: unknown): OfferToolPrices | undefined {
  if (v === undefined || v === null) return undefined;
  const o = strict(v, "terms.tool_prices", HOSTED_TOOL_NAMES);
  const out: Partial<Record<HostedToolName, number>> = {};
  for (const name of HOSTED_TOOL_NAMES) {
    const raw = o[name];
    if (raw === undefined || raw === null) continue;
    out[name] = int(raw, `terms.tool_prices.${name}`, I64_MIN, I64_MAX);
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function parseTimeWindows(v: unknown): readonly OfferTimeWindow[] | undefined {
  if (v === undefined || v === null) return undefined;
  if (!Array.isArray(v)) throw new OfferError("terms.time_windows must be an array");
  if (v.length === 0) return undefined;
  const out: OfferTimeWindow[] = [];
  for (let i = 0; i < v.length; i++) {
    const what = `terms.time_windows[${i}]`;
    const w = strict(v[i], what, TIME_WINDOW_FIELDS);
    if (!Array.isArray(w.utc_days)) throw new OfferError(`${what}.utc_days must be an array`);
    const utcDays = w.utc_days.map((d, j) => int(d, `${what}.utc_days[${j}]`, I64_MIN, I64_MAX));
    const lc = parseLongContext(w.long_context, `${what}.long_context`);
    out.push({
      utc_days: utcDays,
      utc_start_minute: int(w.utc_start_minute, `${what}.utc_start_minute`, I64_MIN, I64_MAX),
      utc_end_minute: int(w.utc_end_minute, `${what}.utc_end_minute`, I64_MIN, I64_MAX),
      input_microusd_per_million: int(w.input_microusd_per_million, `${what}.input`, I64_MIN, I64_MAX),
      output_microusd_per_million: int(w.output_microusd_per_million, `${what}.output`, I64_MIN, I64_MAX),
      cache_read_microusd_per_million: optInt(w.cache_read_microusd_per_million, `${what}.cache_read`, I64_MIN, I64_MAX),
      cache_write_microusd_per_million: optInt(w.cache_write_microusd_per_million, `${what}.cache_write`, I64_MIN, I64_MAX),
      cache_write_1h_microusd_per_million: optInt(w.cache_write_1h_microusd_per_million, `${what}.cache_write_1h`, I64_MIN, I64_MAX),
      ...(lc === null ? {} : { long_context: lc }),
    });
  }
  return out;
}

const TERMS_FIELDS = [
  "endpoint_id",
  "credential_generation",
  "config_fingerprint",
  "model",
  "protocol",
  "mapping_fingerprint",
  "service_region",
  "quantization",
  "tier",
  "max_concurrency",
  "limits",
  "input_microusd_per_million",
  "output_microusd_per_million",
  "cache_read_microusd_per_million",
  "cache_write_microusd_per_million",
  "cache_write_1h_microusd_per_million",
  "media",
  "long_context",
  "service_tiers",
  "tool_prices",
  "time_windows",
  "currency",
  "valid_until",
];

export function parseTerms(v: unknown): OfferTerms {
  const o = strict(v, "terms", TERMS_FIELDS);
  if (!isProtocol(o.protocol)) throw new OfferError("terms.protocol is not a protocol");
  const longContext = parseLongContext(o.long_context, "terms.long_context");
  const serviceTiers = parseServiceTiers(o.service_tiers);
  const toolPrices = parseToolPrices(o.tool_prices);
  const timeWindows = parseTimeWindows(o.time_windows);
  return {
    endpoint_id: str(o.endpoint_id, "terms.endpoint_id"),
    credential_generation: int(o.credential_generation, "terms.credential_generation", 0, I64_MAX),
    config_fingerprint: str(o.config_fingerprint, "terms.config_fingerprint"),
    model: str(o.model, "terms.model"),
    protocol: o.protocol,
    mapping_fingerprint: optStr(o.mapping_fingerprint, "terms.mapping_fingerprint"),
    service_region: optStr(o.service_region, "terms.service_region"),
    ...(o.quantization == null ? {} : { quantization: str(o.quantization, "terms.quantization") }),
    ...(o.tier == null ? {} : { tier: str(o.tier, "terms.tier") }),
    max_concurrency: int(o.max_concurrency, "terms.max_concurrency", 0, U32),
    limits: parseLimits(o.limits),
    input_microusd_per_million: int(o.input_microusd_per_million, "terms.input", I64_MIN, I64_MAX),
    output_microusd_per_million: int(o.output_microusd_per_million, "terms.output", I64_MIN, I64_MAX),
    cache_read_microusd_per_million: optInt(o.cache_read_microusd_per_million, "terms.cache_read", I64_MIN, I64_MAX),
    cache_write_microusd_per_million: optInt(o.cache_write_microusd_per_million, "terms.cache_write", I64_MIN, I64_MAX),
    cache_write_1h_microusd_per_million: optInt(o.cache_write_1h_microusd_per_million, "terms.cache_write_1h", I64_MIN, I64_MAX),
    media: parseMedia(o.media),
    ...(longContext === null ? {} : { long_context: longContext }),
    ...(serviceTiers === undefined ? {} : { service_tiers: serviceTiers }),
    ...(toolPrices === undefined ? {} : { tool_prices: toolPrices }),
    ...(timeWindows === undefined ? {} : { time_windows: timeWindows }),
    currency: str(o.currency, "terms.currency"),
    valid_until: optInt(o.valid_until, "terms.valid_until", I64_MIN, I64_MAX),
  };
}

const STATUSES = new Set(["draft", "submitted", "approved", "rejected", "withdrawn", "suspended"]);

/** A stored provider_offer_versions.record (OfferVersion; unknown fields of the version are ignored, of its terms refused). */
export function parseOfferVersion(text: string): OfferVersion {
  const v: unknown = parsePlain(text);
  if (v === null || typeof v !== "object" || Array.isArray(v)) throw new OfferError("offer record must be an object");
  const o = v as Obj;
  if (typeof o.status !== "string" || !STATUSES.has(o.status)) throw new OfferError("offer status is not a status");
  for (const f of ["actor_user_id", "reason"]) str(o[f], `offer.${f}`);
  int(o.created_at, "offer.created_at", I64_MIN, I64_MAX);
  return {
    offer_id: str(o.offer_id, "offer.offer_id"),
    version: int(o.version, "offer.version", 0, I64_MAX),
    workspace_id: str(o.workspace_id, "offer.workspace_id"),
    owner_user_id: str(o.owner_user_id, "offer.owner_user_id"),
    terms: parseTerms(o.terms),
    status: o.status as OfferStatus,
  };
}

// ---------------------------------------------------------------- the rules

/** Whether `protocol` bills in units alone (settles_in_units_alone). */
function settlesInUnitsAlone(p: Protocol): boolean {
  return p === "open_ai_speech" || p === "open_ai_translations" || p === "open_ai_videos";
}

/** Protocol::billing_unit: the non-token unit an offer may price, or null for token-only protocols. */
export function billingUnit(p: Protocol): string | null {
  switch (p) {
    case "open_ai_image_generations":
    case "open_ai_image_edits":
      return "images";
    case "open_ai_speech":
      return "characters";
    case "open_ai_transcriptions":
    case "open_ai_translations":
    case "open_ai_videos":
      return "seconds";
    case "rerank":
      return "requests";
    default:
      return null;
  }
}

/** `valid_selector`: `*`, or lowercase segments of [a-z0-9._-] joined by `:`, at most 64 bytes. */
export function validSelector(selector: string): boolean {
  return selector === "*" || (selector.length > 0 && selector.length <= 64 && selector.split(":").every((seg) => /^[a-z0-9._-]+$/.test(seg)));
}

function hasAnyInputUnitPrices(prices: OfferInputUnitPrices | null | undefined): boolean {
  return prices != null && Object.values(prices).some((v) => v != null);
}

export function inputUnitPricesValid(prices: OfferInputUnitPrices | null | undefined, p: Protocol): boolean {
  if (prices == null) return true;
  const entries = Object.entries(prices).filter(([, v]) => v != null);
  if (entries.length === 0) return true;
  const allowed = allowedInputMediaPriceKinds(p);
  if (allowed.length === 0) return false;
  for (const [k, price] of entries) {
    if (!(allowed as readonly string[]).includes(k)) return false;
    if (!Number.isSafeInteger(price) || price! < 0 || price! > MAX_INPUT_MEDIA_PRICE_MICROUSD) return false;
  }
  return true;
}

export function pricingVersionValid(version: VideoPricingVersion | null | undefined, p: Protocol): boolean {
  if (version == null) return true;
  return p === "open_ai_videos" && version === "2.5";
}

/**
 * Whether the input terms of an offer hold:
 * - `input_video_second_prices`: `open_ai_videos` with `pricing_version: "2.5"` alone, each price in range.
 * - `input_images_free`: `open_ai_videos` (with `pricing_version: "2.5"`) or `open_ai_image_edits`, integer 1..MAX_INPUT_IMAGES_FREE,
 *   and only beside `input_unit_prices.input_images`.
 */
export function videoInputTermsValid(m: Pick<OfferMediaTerms, "input_unit_prices" | "pricing_version" | "input_video_second_prices" | "input_images_free">, p: Protocol): boolean {
  const table = m.input_video_second_prices ?? null;
  const free = m.input_images_free ?? null;
  if (table === null && free === null) return true;
  if (table !== null) {
    if (p !== "open_ai_videos" || m.pricing_version !== "2.5") return false;
    for (const [k, price] of Object.entries(table)) {
      if (!(INPUT_VIDEO_PRICE_RESOLUTIONS as readonly string[]).includes(k)) return false;
      if (price != null && (!Number.isSafeInteger(price) || price < 0 || price > MAX_INPUT_MEDIA_PRICE_MICROUSD)) return false;
    }
  }
  if (free !== null) {
    if (p === "open_ai_videos") {
      if (m.pricing_version !== "2.5") return false;
    } else if (p !== "open_ai_image_edits") {
      return false;
    }
    if (!Number.isSafeInteger(free) || free < 1 || free > MAX_INPUT_IMAGES_FREE || m.input_unit_prices?.input_images == null) return false;
  }
  return true;
}

function mediaValid(m: OfferMediaTerms, p: Protocol): boolean {
  const tokenRate = (r: number | null) => r === null || (r >= 0 && r <= MAX_PRICE_MICROUSD_PER_MILLION);
  const units = Object.entries(m.unit_prices);
  return (
    !(settlesInUnitsAlone(p) && !("*" in m.unit_prices)) &&
    !(hasAnyInputUnitPrices(m.input_unit_prices) && !("*" in m.unit_prices)) &&
    tokenRate(m.image_input_microusd_per_million) &&
    tokenRate(m.audio_input_microusd_per_million) &&
    tokenRate(m.image_output_microusd_per_million) &&
    tokenRate(m.audio_output_microusd_per_million) &&
    inputUnitPricesValid(m.input_unit_prices, p) &&
    pricingVersionValid(m.pricing_version, p) &&
    videoInputTermsValid(m, p) &&
    (units.length === 0 ||
      (billingUnit(p) !== null && units.length <= MAX_UNIT_PRICES && "*" in m.unit_prices && units.every(([s, price]) => validSelector(s) && price >= 0 && price <= MAX_UNIT_PRICE_MICROUSD_PER_MILLION)))
  );
}

function limitsValid(l: ProviderLimits): boolean {
  if (l.requests_per_minute !== null && !(l.requests_per_minute >= 1 && l.requests_per_minute <= 10_000_000)) return false;
  if (l.tokens_per_minute !== null && !(l.tokens_per_minute >= 1 && l.tokens_per_minute <= 1_000_000_000_000)) return false;
  if (l.shared_group === null && l.shared_max_concurrency === null) return true;
  if (l.shared_group !== null && l.shared_max_concurrency !== null) {
    const g = l.shared_group;
    return g.length > 0 && g.length <= 64 && /^[A-Za-z0-9._-]+$/.test(g) && l.shared_max_concurrency >= 1 && l.shared_max_concurrency <= MAX_CONCURRENCY;
  }
  return false;
}

const utf8Bytes = (s: string) => new TextEncoder().encode(s).byteLength;
/** Rust's `str::trim` strips White_Space. */
const trimmed = (s: string) => s.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, "");

export function longContextValid(lc: OfferLongContextTerms | null | undefined): boolean {
  if (lc == null) return true;
  const price = (r: number) => r >= 0 && r <= MAX_PRICE_MICROUSD_PER_MILLION;
  return (
    lc.threshold_input_tokens >= MIN_LONG_CONTEXT_THRESHOLD &&
    lc.threshold_input_tokens <= MAX_LONG_CONTEXT_THRESHOLD &&
    price(lc.input_microusd_per_million) &&
    price(lc.output_microusd_per_million) &&
    (lc.cache_read_microusd_per_million === null || (price(lc.cache_read_microusd_per_million) && lc.cache_read_microusd_per_million <= lc.input_microusd_per_million)) &&
    (lc.cache_write_microusd_per_million === null || price(lc.cache_write_microusd_per_million)) &&
    (lc.cache_write_1h_microusd_per_million === null || price(lc.cache_write_1h_microusd_per_million))
  );
}

export function serviceTiersValid(tiers: OfferServiceTiers | null | undefined): boolean {
  if (tiers == null) return true;
  const price = (r: number) => r >= 0 && r <= MAX_PRICE_MICROUSD_PER_MILLION;
  for (const [k, tier] of Object.entries(tiers)) {
    if (!(SERVICE_TIER_NAMES as readonly string[]).includes(k)) return false;
    if (tier == null) continue;
    if (
      !price(tier.input_microusd_per_million) ||
      !price(tier.output_microusd_per_million) ||
      (tier.cache_read_microusd_per_million !== null && (!price(tier.cache_read_microusd_per_million) || tier.cache_read_microusd_per_million > tier.input_microusd_per_million)) ||
      (tier.cache_write_microusd_per_million !== null && !price(tier.cache_write_microusd_per_million)) ||
      (tier.cache_write_1h_microusd_per_million !== null && !price(tier.cache_write_1h_microusd_per_million)) ||
      !longContextValid(tier.long_context)
    ) {
      return false;
    }
  }
  return true;
}

export function toolPricesValid(prices: OfferToolPrices | null | undefined): boolean {
  if (prices == null) return true;
  for (const [k, p] of Object.entries(prices)) {
    if (!(HOSTED_TOOL_NAMES as readonly string[]).includes(k)) return false;
    if (p == null) continue;
    if (!Number.isSafeInteger(p) || p < 0 || p > MAX_TOOL_PRICE_MICROUSD) return false;
  }
  return true;
}

function hasNonTokenMediaPricing(m: OfferMediaTerms): boolean {
  return (
    m.image_input_microusd_per_million !== null ||
    m.audio_input_microusd_per_million !== null ||
    m.image_output_microusd_per_million !== null ||
    m.audio_output_microusd_per_million !== null ||
    Object.keys(m.unit_prices).length > 0 ||
    hasAnyInputUnitPrices(m.input_unit_prices) ||
    m.pricing_version != null ||
    (m.input_video_second_prices != null && Object.values(m.input_video_second_prices).some((v) => v != null)) ||
    m.input_images_free != null
  );
}

function hasServiceTiers(tiers: OfferServiceTiers | null | undefined): boolean {
  return tiers != null && Object.values(tiers).some((v) => v != null);
}

export function timeWindowsValid(t: Pick<OfferTerms, "protocol" | "media" | "long_context" | "service_tiers" | "time_windows">): boolean {
  if (!hasTimeWindowsOfferTerms(t)) return true;
  if (!isGeneration(t.protocol)) return false;
  if (hasServiceTiers(t.service_tiers)) return false;
  if (hasNonTokenMediaPricing(t.media)) return false;
  return validateOfferTimeWindows(t.time_windows, { hasBaseLongContext: t.long_context != null }).ok;
}

/** `validate_terms`: whether an offer's terms are in range at `at` (Unix seconds). */
export function validTerms(t: OfferTerms, at: number): boolean {
  const price = (r: number) => r >= 0 && r <= MAX_PRICE_MICROUSD_PER_MILLION;
  if (settlesInUnitsAlone(t.protocol) && !("*" in t.media.unit_prices)) return false;
  return !(
    t.endpoint_id.length === 0 ||
    utf8Bytes(t.endpoint_id) > 128 ||
    trimmed(t.model).length === 0 ||
    utf8Bytes(t.model) > 256 ||
    t.model === "*" ||
    t.credential_generation === 0 ||
    utf8Bytes(t.config_fingerprint) !== 64 ||
    (t.service_region !== null && !(SERVICE_REGIONS as readonly string[]).includes(t.service_region)) ||
    !variantTermsValid(t) ||
    t.currency !== "USD" ||
    !(t.max_concurrency >= 1 && t.max_concurrency <= MAX_CONCURRENCY) ||
    (t.limits !== null && !limitsValid(t.limits)) ||
    !price(t.input_microusd_per_million) ||
    !price(t.output_microusd_per_million) ||
    (t.cache_read_microusd_per_million !== null && (!price(t.cache_read_microusd_per_million) || t.cache_read_microusd_per_million > t.input_microusd_per_million)) ||
    (t.cache_write_microusd_per_million !== null && !price(t.cache_write_microusd_per_million)) ||
    (t.cache_write_1h_microusd_per_million !== null && !price(t.cache_write_1h_microusd_per_million)) ||
    !mediaValid(t.media, t.protocol) ||
    !longContextValid(t.long_context) ||
    !serviceTiersValid(t.service_tiers) ||
    !toolPricesValid(t.tool_prices) ||
    !timeWindowsValid(t) ||
    (t.valid_until !== null && (t.valid_until <= at || t.valid_until > LATEST_END_DATE))
  );
}

/** `prices_mapping`: the same exact mapping, or for an offer saved before mapping binding, the same endpoint revision. */
export function pricesMapping(e: ProviderEndpoint, t: OfferTerms): boolean {
  if (e.id !== t.endpoint_id) return false;
  const m = e.config.mappings.find((x) => x.requested_model === t.model && x.protocol === t.protocol);
  if (!m) return false;
  return t.mapping_fingerprint !== null ? t.mapping_fingerprint === mappingFingerprint(e.id, m) : e.credential_generation === t.credential_generation && e.config_fingerprint === t.config_fingerprint;
}

/** `binding_holds`. */
export function bindingHolds(e: ProviderEndpoint, t: OfferTerms): boolean {
  return e.enabled && pricesMapping(e, t);
}

/** `validate_record_binding`. */
export function recordBindingHolds(e: ProviderEndpoint, r: OfferVersion): boolean {
  return bindingHolds(e, r.terms) && e.workspace_id === r.workspace_id;
}

/** `current_pass`: the newest evidence of an offer's pair when it is a current pass of the endpoint as it is now. */
export function currentPass(e: ProviderEndpoint, t: OfferTerms, latest: VerificationRecord | null, at: number): VerificationRecord | null {
  if (latest === null) return null;
  const ok =
    e.id === t.endpoint_id &&
    latest.credential_generation === e.credential_generation &&
    latest.config_fingerprint === e.config_fingerprint &&
    latest.outcome === "pass" &&
    latest.checked_at <= at &&
    latest.expires_at > at;
  return ok ? latest : null;
}

/**
 * `meter_shown`: for an API that may bill units, whether the probe behind the pass reported the
 * meter the offer prices (units for a unit price, tokens for a token price; a unit-priced rerank
 * bills the request itself). A pass without a report, and every token-only API, is taken as is.
 * `report` is null when there is no report row; undefined cost means the row did not parse, which
 * fails the read as the server's `?` does.
 */
export function meterShown(t: OfferTerms, cost: ProbeCost | null): boolean {
  if (billingUnit(t.protocol) === null || cost === null) return true;
  const unitPriced = Object.keys(t.media.unit_prices).length > 0;
  if (unitPriced && t.protocol === "rerank") return true;
  return unitPriced ? cost.units_reported > 0 : cost.input_tokens_reported + cost.output_tokens_reported > 0;
}

/** The limits a provider's quota group shares (capacity_limits::Limits). */
export interface DispatchLimits {
  readonly concurrent: number | null;
  readonly requests_per_minute: number | null;
  readonly tokens_per_minute: number | null;
}

/** `Limits::merge`: the tighter of each. */
export function mergeLimits(a: DispatchLimits, b: DispatchLimits): DispatchLimits {
  const min = (x: number | null, y: number | null) => (x !== null && y !== null ? Math.min(x, y) : (x ?? y));
  return { concurrent: min(a.concurrent, b.concurrent), requests_per_minute: min(a.requests_per_minute, b.requests_per_minute), tokens_per_minute: min(a.tokens_per_minute, b.tokens_per_minute) };
}

/** inference.rs `quota_key`: the quota group of an offer with limits, as the JSON the server keys it by. */
export function quotaKey(workspace: string, t: OfferTerms): string | null {
  const l = t.limits;
  if (l === null || (l.requests_per_minute === null && l.tokens_per_minute === null && l.shared_group === null)) return null;
  return l.shared_group !== null ? JSON.stringify([workspace, "shared", l.shared_group]) : JSON.stringify([workspace, "service", t.endpoint_id, t.model, t.protocol]);
}
