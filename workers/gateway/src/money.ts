import { customerRate, includeRate, maxCustomerRate, rateBound, UNDECODED, type CustomerRate, type MediaRates } from "@gray/holds";
import {
  customerRates,
  EVIDENCE_HOSTED_TOOLS,
  EVIDENCE_INPUT_MEDIA_KINDS,
  type EvidenceInputMediaKind,
  type FinalizationEvidence,
  type HostedToolCounts,
  type HostedToolPrices,
  type InputMediaCounts,
  type InputMediaPrices,
} from "@gray/ledger-keys";
import {
  matchVideoUnitPrice,
  reservation,
  type Bound,
  type UnmeasuredInputClip,
  type VideoInputMediaBounds,
  type VideoPricingContext,
} from "@gray/media";
import { tokenSides, usageCostParts as counterCostParts, type BilledTokens, type HostedToolName, type ServiceTierName } from "@gray/protocol";
import { isPriorityRouteTier } from "@gray/routing";
import { activeGatewayTimeWindowIndex, MAX_INPUT_IMAGES_FREE, routeTierOf } from "@gray/snapshot";
import { hasVideoV25MediaTerms, isVideoOfferRoutable, type SupplierQuote } from "./snapshot.ts";
export { hasVideoV25MediaTerms, isVideoOfferRoutable };

/**
 * The charge of an answer and what its supplier is owed, as gray-ledger computes them so the
 * projection's checks find the same amounts (crates/gray-ledger/src/supply.rs `usage_cost`,
 * `TokenRates::with_cache`, `FinalizationEvidence::validate`). Text tokens only: an endpoint that
 * prices image or audio tokens apart, or bills units, needs `modality_usage` first (not ported; such
 * routes are left out of the snapshot's text routes until it is).
 */

/** Per-component rates with gray-ledger's fallbacks: cache read and write at input, the 1-hour write at the write rate. */
export interface TextRates {
  readonly input: bigint;
  readonly output: bigint;
  readonly cacheRead: bigint;
  readonly cacheWrite: bigint;
  readonly cacheWrite1h: bigint;
}

export function withCache(input: bigint, output: bigint, cacheRead: bigint | undefined, cacheWrite: bigint | undefined, cacheWrite1h: bigint | undefined): TextRates {
  const write = cacheWrite ?? input;
  return { input, output, cacheRead: cacheRead ?? input, cacheWrite: write, cacheWrite1h: cacheWrite1h ?? write };
}

export function customerTextRates(rate: CustomerRate): TextRates {
  return withCache(rate.input, rate.output, rate.cacheRead, rate.cacheWrite, rate.cacheWrite1h);
}

export function quoteTextRates(quote: SupplierQuote): TextRates {
  const opt = (v: number | null) => (v === null ? undefined : BigInt(v));
  return withCache(BigInt(quote.input), BigInt(quote.output), opt(quote.cacheRead), opt(quote.cacheWrite), opt(quote.cacheWrite1h));
}

/** A price in a quote must be a non-negative safe integer (the snapshot is checked, never trusted to be). */
function price(v: number): bigint | undefined {
  return Number.isSafeInteger(v) && v >= 0 ? BigInt(v) : undefined;
}

/**
 * The customer rate of a supplier's quote with the platform fee (the server's
 * `CustomerRate::from_quote`): each component ceiling(quote x (10000 + fee) / 10000). Undefined
 * when a price is not a non-negative integer or the rate leaves u64.
 */
export function customerRateOf(quote: SupplierQuote, feeBps: number): CustomerRate | undefined {
  const rate = (v: number) => {
    const p = price(v);
    return p === undefined ? undefined : customerRate(p, feeBps);
  };
  const input = rate(quote.input);
  const output = rate(quote.output);
  if (input === undefined || output === undefined) return undefined;
  const optional = (v: number | null): { ok: true; value: bigint | undefined } | { ok: false } => {
    if (v === null) return { ok: true, value: undefined };
    const r = rate(v);
    return r === undefined ? { ok: false } : { ok: true, value: r };
  };
  const cacheRead = optional(quote.cacheRead);
  const cacheWrite = optional(quote.cacheWrite);
  const cacheWrite1h = optional(quote.cacheWrite1h);
  if (!cacheRead.ok || !cacheWrite.ok || !cacheWrite1h.ok) return undefined;
  return { input, output, cacheRead: cacheRead.value, cacheWrite: cacheWrite.value, cacheWrite1h: cacheWrite1h.value, feeBps, media: {} };
}

/**
 * The quote's unit price for a request with these unit-price selectors, most specific first, else its
 * `*` price unless `strictSelectors` is true (provider_offers.rs `OfferMediaTerms::unit_price`);
 * undefined when the offer bills by tokens or has no explicit price for strict selectors. Only the
 * offer's own entries count: a selector is client text, and `constructor` is a valid one.
 */
export function unitPriceOf(
  quote: SupplierQuote,
  selectors: readonly string[],
  strictSelectors = false,
  videoPricing?: VideoPricingContext,
): number | undefined {
  const prices = quote.media.unitPrices;
  if (videoPricing !== undefined && quote.media.pricingVersion === "2.5") {
    const matched = matchVideoUnitPrice(prices, videoPricing);
    return matched.ok ? matched.rate : undefined;
  }
  for (const s of selectors) if (Object.hasOwn(prices, s)) return prices[s];
  if (strictSelectors) return undefined;
  return Object.hasOwn(prices, "*") ? prices["*"] : undefined;
}

/**
 * The supplier's image, audio and unit prices of a quote for a request with these selectors
 * (inference.rs `supplier_media`), the ones the evidence freezes beside the customer's. Undefined when
 * a price is not a non-negative safe integer (the server's `u64::try_from` refusing a negative one).
 */
export function supplierMediaOf(
  quote: SupplierQuote,
  selectors: readonly string[],
  strictSelectors = false,
  videoPricing?: VideoPricingContext,
): MediaRates | undefined {
  const opt = (v: number | null | undefined): { ok: true; value: bigint | undefined } | { ok: false } => {
    if (v === null || v === undefined) return { ok: true, value: undefined };
    const p = price(v);
    return p === undefined ? { ok: false } : { ok: true, value: p };
  };
  const m = quote.media;
  const imageInput = opt(m.imageInput);
  const audioInput = opt(m.audioInput);
  const imageOutput = opt(m.imageOutput);
  const audioOutput = opt(m.audioOutput);
  const unit = opt(unitPriceOf(quote, selectors, strictSelectors, videoPricing));
  if (!imageInput.ok || !audioInput.ok || !imageOutput.ok || !audioOutput.ok || !unit.ok) return undefined;
  return { imageInput: imageInput.value, audioInput: audioInput.value, imageOutput: imageOutput.value, audioOutput: audioOutput.value, unit: unit.value };
}

/** Whether a quote sets any image, audio or unit price (`MediaRates::is_empty` of its supplier media): only then do they join the price version. */
export function hasMedia(media: MediaRates): boolean {
  return media.imageInput !== undefined || media.audioInput !== undefined || media.imageOutput !== undefined || media.audioOutput !== undefined || media.unit !== undefined;
}

/** A route's price for one model API request: the customer rate, and the supplier's media prices it derives from (both frozen into the evidence). */
export interface PricedQuote {
  readonly rate: CustomerRate;
  readonly supplierMedia: MediaRates;
}

/** One UTC time-of-day pricing window on a quote, converted to all-in buyer `CustomerRate` (no fee split). */
export interface WindowCustomerRate {
  readonly utcDays: readonly number[];
  readonly utcStartMinute: number;
  readonly utcEndMinute: number;
  readonly rate: CustomerRate;
}

/**
 * Customer-priced (all-in) rates for every UTC time window declared on `quote`.
 * Canonical gateway helper so callers (such as `/v1/models` listings) never read raw supplier
 * window token fields or construct ad-hoc `SupplierQuote` copies outside `money.ts`.
 */
export function windowCustomerRatesOf(quote: SupplierQuote, feeBps: number): readonly WindowCustomerRate[] {
  const windows = quote.timeWindows;
  if (windows === undefined || windows.length === 0) return [];
  const out: WindowCustomerRate[] = [];
  for (const w of windows) {
    const rate = customerRateOf(
      {
        ...quote,
        input: w.input,
        output: w.output,
        cacheRead: w.cacheRead,
        cacheWrite: w.cacheWrite,
        cacheWrite1h: w.cacheWrite1h,
        timeWindows: undefined,
      },
      feeBps,
    );
    if (rate === undefined) continue;
    out.push({ utcDays: w.utcDays, utcStartMinute: w.utcStartMinute, utcEndMinute: w.utcEndMinute, rate });
  }
  return out;
}

/**
 * Resolves `quote` at the single UTC pricing instant `pricedAtMs` (`timeWindow(pricedAtMs)` outermost):
 * when an entry in `quote.timeWindows` is active at `pricedAtMs`, returns a resolved `SupplierQuote`
 * carrying that window's token rates and `longContext` (with `timeWindows` stripped); otherwise returns
 * the base rates (with `timeWindows` stripped if present, or `quote` directly when unwindowed).
 */
export function resolveSupplierQuoteAt(quote: SupplierQuote, pricedAtMs: number): SupplierQuote {
  const windows = quote.timeWindows;
  if (windows === undefined || windows.length === 0) return quote;
  const idx = activeGatewayTimeWindowIndex(windows, pricedAtMs);
  if (idx < 0) {
    const { timeWindows: _tw, ...rest } = quote;
    return rest;
  }
  const w = windows[idx]!;
  const { timeWindows: _tw, longContext: _lc, ...rest } = quote;
  return {
    ...rest,
    input: w.input,
    output: w.output,
    cacheRead: w.cacheRead,
    cacheWrite: w.cacheWrite,
    cacheWrite1h: w.cacheWrite1h,
    ...(w.longContext === undefined ? {} : { longContext: w.longContext }),
  };
}

/**
 * `CustomerRate::from_quote(quote, fee, selectors)` for the model APIs: resolves `quote` at
 * `pricedAtMs`, then prices text rates via `customerRateOf` and each image, audio and unit price
 * the quote sets for these selectors plus the fee (`MediaRates::customer`). The rate bills units
 * when the quote has a unit price for the request (`bills_units`). Undefined when a price is not a
 * non-negative integer or leaves u64.
 */
export function pricedQuoteOf(
  quote: SupplierQuote,
  feeBps: number,
  selectors: readonly string[],
  pricedAtMs: number,
  strictSelectors = false,
  videoPricing?: VideoPricingContext,
): PricedQuote | undefined {
  const resolved = resolveSupplierQuoteAt(quote, pricedAtMs);
  const text = customerRateOf(resolved, feeBps);
  const supplier = supplierMediaOf(resolved, selectors, strictSelectors, videoPricing);
  if (text === undefined || supplier === undefined) return undefined;
  const customer = (v: bigint | undefined): { ok: true; value: bigint | undefined } | { ok: false } => {
    if (v === undefined) return { ok: true, value: undefined };
    const r = customerRate(v, feeBps);
    return r === undefined ? { ok: false } : { ok: true, value: r };
  };
  const imageInput = customer(supplier.imageInput);
  const audioInput = customer(supplier.audioInput);
  const imageOutput = customer(supplier.imageOutput);
  const audioOutput = customer(supplier.audioOutput);
  const unit = customer(supplier.unit);
  if (!imageInput.ok || !audioInput.ok || !imageOutput.ok || !audioOutput.ok || !unit.ok) return undefined;
  return { rate: { ...text, media: { imageInput: imageInput.value, audioInput: audioInput.value, imageOutput: imageOutput.value, audioOutput: audioOutput.value, unit: unit.value } }, supplierMedia: supplier };
}

/**
 * A generation route's price (`CustomerRate::from_quote` with its media, inference.rs `supplier_media`)
 * evaluated at `pricedAtMs`: its text rates and its image and audio token prices with the platform fee,
 * which the hold sizes the request by (@gray/holds: output at the dearest of text, image and audio) and
 * the settlement bills each modality at (`prices_modalities`, `modality_usage`). A unit price is no
 * generation API's measure and is left out. Undefined when a price is not a non-negative safe integer.
 */
export function generationPriceOf(quote: SupplierQuote, feeBps: number, pricedAtMs: number): PricedQuote | undefined {
  const priced = pricedQuoteOf(quote, feeBps, [], pricedAtMs);
  if (priced === undefined) return undefined;
  const { unit: _unit, ...media } = priced.rate.media;
  const { unit: _supplierUnit, ...supplierMedia } = priced.supplierMedia;
  return { rate: { ...priced.rate, media }, supplierMedia };
}

/** Whether a price prices image or audio tokens apart from text (`prices_modalities`). */
export function pricesModalities(media: MediaRates): boolean {
  return media.imageInput !== undefined || media.audioInput !== undefined || media.imageOutput !== undefined || media.audioOutput !== undefined;
}

/**
 * How a route satisfies a requested `service_tier` / `speed`:
 * - `"native_tier"`: the route's approved quote carries a native `serviceTiers[requestedTier]` rate table with no
 *   `timeWindows` (forward `service_tier` / `speed` upstream and bill `serviceTiers[requestedTier]` if confirmed).
 * - `"dedicated_tier"`: the caller requested `service_tier: "priority"`, the route is a direct/endpoint route (never
 *   `lane_relay`, whose peer hop does not strip `/service_tier` under `gray-lane-rewrites-v4`), and its offer tier is
 *   `"fast"` or `"priority"`. Billed once at the route's own base approved offer quote and `service_tier` is stripped
 *   before forwarding upstream.
 * - `"none"`: the route does not satisfy `requestedTier`.
 */
export type PriorityRouteKind = "native_tier" | "dedicated_tier" | "none";

export function priorityRouteKind(
  route: { readonly auth?: string; readonly tier?: string | null; readonly tag?: { readonly tier: string | null } | null; readonly quote: SupplierQuote },
  requestedTier: ServiceTierName | null,
): PriorityRouteKind {
  if (requestedTier === null) return "none";
  if (effectiveSupplierQuote(route.quote, requestedTier, false, 0) !== undefined) return "native_tier";
  if (requestedTier === "priority" && route.auth !== "lane_relay" && isPriorityRouteTier(routeTierOf(route))) return "dedicated_tier";
  return "none";
}

/**
 * The service-tier key passed into quote/hold rate lookup (`effectiveSupplierQuote`, `quoteLongContextThreshold`,
 * `routingGenerationPriceOf`, `holdGenerationPriceOf`): `null` for a `"dedicated_tier"` route so its base approved
 * offer quote is billed once without a second tier lookup, else `requestedTier`.
 */
export function quoteServiceTierFor(
  route: { readonly auth?: string; readonly tier?: string | null; readonly tag?: { readonly tier: string | null } | null; readonly quote: SupplierQuote },
  requestedTier: ServiceTierName | null,
): ServiceTierName | null {
  return priorityRouteKind(route, requestedTier) === "dedicated_tier" ? null : requestedTier;
}

/**
 * Resolves the effective supplier token quote in canonical order:
 * `timeWindow(pricedAtMs) -> serviceTier -> longContext`.
 * Under Option A (2026-12-18), `timeWindows` and `serviceTier !== null` are mutually exclusive
 * (returns `undefined` as defense-in-depth alongside offer validation).
 * Returns `undefined` when the requested service tier or long-context tier is not configured.
 */
export function effectiveSupplierQuote(
  quote: SupplierQuote,
  serviceTier: ServiceTierName | null,
  longContext: boolean,
  pricedAtMs: number,
): SupplierQuote | undefined {
  if (serviceTier !== null && quote.timeWindows !== undefined && quote.timeWindows.length > 0) {
    return undefined;
  }
  const resolved = resolveSupplierQuoteAt(quote, pricedAtMs);
  if (serviceTier === null) {
    if (!longContext) return resolved;
    const lc = resolved.longContext;
    if (lc === undefined) return undefined;
    return {
      ...resolved,
      input: lc.input,
      output: lc.output,
      cacheRead: lc.cacheRead,
      cacheWrite: lc.cacheWrite,
      cacheWrite1h: lc.cacheWrite1h,
    };
  }
  const tier = resolved.serviceTiers?.[serviceTier];
  if (tier === undefined) return undefined;
  if (!longContext) {
    return {
      ...resolved,
      input: tier.input,
      output: tier.output,
      cacheRead: tier.cacheRead,
      cacheWrite: tier.cacheWrite,
      cacheWrite1h: tier.cacheWrite1h,
    };
  }
  const lc = tier.longContext;
  if (lc === undefined) return undefined;
  return {
    ...resolved,
    input: lc.input,
    output: lc.output,
    cacheRead: lc.cacheRead,
    cacheWrite: lc.cacheWrite,
    cacheWrite1h: lc.cacheWrite1h,
  };
}

/**
 * The long-context threshold configured on `quote` for `(serviceTier, pricedAtMs)`, or `undefined` if none.
 */
export function quoteLongContextThreshold(
  quote: SupplierQuote,
  serviceTier: ServiceTierName | null,
  pricedAtMs: number,
): number | undefined {
  if (serviceTier !== null && quote.timeWindows !== undefined && quote.timeWindows.length > 0) {
    return undefined;
  }
  const resolved = resolveSupplierQuoteAt(quote, pricedAtMs);
  if (serviceTier === null) return resolved.longContext?.thresholdInputTokens;
  return resolved.serviceTiers?.[serviceTier]?.longContext?.thresholdInputTokens;
}

/**
 * Resolves the expected customer-facing generation price of `quote` strictly at `pricedAtMs` for
 * `(serviceTier, expectLongContext)`. Used for routing utility ranking, price-overflow guards,
 * session comparisons, and `max_price` filtering; credit-hold bounding uses `holdGenerationPriceOf`
 * so the hold still covers worst-case long-context or service-tier downgrade outcomes.
 */
export function routingGenerationPriceOf(
  quote: SupplierQuote,
  feeBps: number,
  serviceTier: ServiceTierName | null,
  expectLongContext: boolean,
  pricedAtMs: number,
): PricedQuote | undefined {
  const effective = effectiveSupplierQuote(quote, serviceTier, expectLongContext, pricedAtMs);
  if (effective === undefined) return undefined;
  return generationPriceOf(effective, feeBps, pricedAtMs);
}

/**
 * Resolves the hold-sizing generation price of `quote` strictly at the single pricing instant `pricedAtMs`
 * for `(serviceTier, mayHitLongContext)`:
 * - Never spans multiple time windows (no cross-window max hold), because admission and settlement
 *   both evaluate at the same frozen `pricedAtMs`.
 * - When the request may cross the long-context threshold, returns the component-wise maximum of base
 *   and long-context rates at `pricedAtMs` so the hold covers either outcome while settlement bills actual tier.
 * - When `serviceTier !== null`, also merges the standard (base) tier envelope (and base long-context
 *   when `baseMayHitLongContext`) so a silent upstream downgrade to standard/default can never exceed
 *   the admitted hold even if a standard component rate exceeds the accelerated tier's rate.
 */
export function holdGenerationPriceOf(
  quote: SupplierQuote,
  feeBps: number,
  serviceTier: ServiceTierName | null,
  mayHitLongContext: boolean,
  pricedAtMs: number,
  baseMayHitLongContext: boolean = mayHitLongContext,
): PricedQuote | undefined {
  const baseQuote = effectiveSupplierQuote(quote, serviceTier, false, pricedAtMs);
  if (baseQuote === undefined) return undefined;
  const basePriced = generationPriceOf(baseQuote, feeBps, pricedAtMs);
  if (basePriced === undefined) return undefined;
  let rate = basePriced.rate;
  if (mayHitLongContext) {
    const lcQuote = effectiveSupplierQuote(quote, serviceTier, true, pricedAtMs);
    if (lcQuote === undefined) return undefined;
    const lcPriced = generationPriceOf(lcQuote, feeBps, pricedAtMs);
    if (lcPriced === undefined) return undefined;
    rate = maxCustomerRate(rate, lcPriced.rate);
  }
  if (serviceTier !== null) {
    const stdQuote = effectiveSupplierQuote(quote, null, false, pricedAtMs);
    if (stdQuote !== undefined) {
      const stdPriced = generationPriceOf(stdQuote, feeBps, pricedAtMs);
      if (stdPriced === undefined) return undefined;
      rate = maxCustomerRate(rate, stdPriced.rate);
    }
    if (baseMayHitLongContext) {
      const stdLcQuote = effectiveSupplierQuote(quote, null, true, pricedAtMs);
      if (stdLcQuote !== undefined) {
        const stdLcPriced = generationPriceOf(stdLcQuote, feeBps, pricedAtMs);
        if (stdLcPriced === undefined) return undefined;
        rate = maxCustomerRate(rate, stdLcPriced.rate);
      }
    }
  }
  return { rate, supplierMedia: basePriced.supplierMedia };
}

/**
 * Supplier and customer per-call prices (micro-USD per call) for the requested hosted tools.
 * Returns `undefined` if any requested tool is unpriced or invalid on `quote`.
 */
export function toolPricesOf(
  quote: SupplierQuote,
  feeBps: number,
  tools: readonly HostedToolName[],
): { readonly supplier: HostedToolPrices; readonly customer: HostedToolPrices } | undefined {
  if (tools.length === 0) return { supplier: {}, customer: {} };
  const supplier: Partial<Record<HostedToolName, bigint>> = {};
  const customer: Partial<Record<HostedToolName, bigint>> = {};
  for (const tool of tools) {
    const raw = quote.toolPrices?.[tool];
    if (raw === undefined) return undefined;
    const sp = price(raw);
    if (sp === undefined) return undefined;
    const cp = customerRate(sp, feeBps);
    if (cp === undefined) return undefined;
    supplier[tool] = sp;
    customer[tool] = cp;
  }
  return { supplier, customer };
}

/** Total micro-USD charge for per-call hosted tool counts at `prices`; undefined on missing price or overflow. */
export function toolChargeOf(calls: HostedToolCounts, prices: HostedToolPrices): bigint | undefined {
  let total = 0n;
  for (const tool of EVIDENCE_HOSTED_TOOLS) {
    const count = calls[tool];
    if (count === undefined || count === 0n) continue;
    const rate = prices[tool];
    if (rate === undefined) return undefined;
    const part = count * rate;
    if (part > I64_MAX || total + part > I64_MAX) return undefined;
    total += part;
  }
  return total;
}

/**
 * Supplier and customer per-unit prices (micro-USD per image or input second) for optional composite video
 * input-media billing (`OfferMediaTerms.input_unit_prices`). Returns `null` when the offer declares none,
 * or `undefined` if any declared price is invalid or overflows.
 */
export function inputMediaPricesOf(
  quote: SupplierQuote,
  feeBps: number,
): { readonly supplier: InputMediaPrices; readonly customer: InputMediaPrices } | null | undefined {
  const rawMap = quote.media.inputUnitPrices;
  if (rawMap === undefined) return null;
  const supplier: Partial<Record<EvidenceInputMediaKind, bigint>> = {};
  const customer: Partial<Record<EvidenceInputMediaKind, bigint>> = {};
  for (const kind of EVIDENCE_INPUT_MEDIA_KINDS) {
    const raw = rawMap[kind];
    if (raw === undefined) continue;
    const sp = price(raw);
    if (sp === undefined) return undefined;
    const cp = customerRate(sp, feeBps);
    if (cp === undefined) return undefined;
    supplier[kind] = sp;
    customer[kind] = cp;
  }
  return Object.keys(supplier).length > 0 ? { supplier, customer } : null;
}

/**
 * The first clip of `unmeasured` whose kind's input seconds the offer prices (`input_video_seconds` for a video clip,
 * `input_audio_seconds` for audio), or null. An offer that prices them cannot take a clip Gray could not measure: its
 * input seconds would hold and settle at 0 while the provider is paid for them (owner ruling 2026-12-15, replacing
 * the bill-0 rule of 2026-12-08 on routes that price input seconds). A price declared but invalid still counts as
 * declared, so the refusal does not depend on whether the offer's prices parse.
 */
export function unmeasuredPricedClip(quote: SupplierQuote, unmeasured: readonly UnmeasuredInputClip[] | undefined): UnmeasuredInputClip | null {
  if (unmeasured === undefined || unmeasured.length === 0) return null;
  const declared = quote.media.inputUnitPrices;
  const byResolution = quote.media.inputVideoSecondPrices !== undefined;
  if (declared === undefined && !byResolution) return null;
  for (const clip of unmeasured) {
    if (clip.kind === "video" && byResolution) return clip;
    if (declared?.[clip.kind === "video" ? "input_video_seconds" : "input_audio_seconds"] !== undefined) return clip;
  }
  return null;
}

/** Measured upper-bound input-media counts to reserve on a video hold for the priced kinds on `prices` (0 for unmeasurable clips). */
export function videoInputMediaHoldBounds(bounds: VideoInputMediaBounds, prices: InputMediaPrices | undefined): InputMediaCounts | undefined {
  if (prices === undefined) return undefined;
  const out: Partial<Record<EvidenceInputMediaKind, bigint>> = {};
  if (prices.input_images !== undefined && bounds.inputImages > 0) {
    out.input_images = BigInt(bounds.inputImages);
  }
  if (prices.input_video_seconds !== undefined && bounds.inputVideoSeconds > 0) {
    out.input_video_seconds = BigInt(bounds.inputVideoSeconds);
  }
  if (prices.input_audio_seconds !== undefined && bounds.inputAudioSeconds > 0) {
    out.input_audio_seconds = BigInt(bounds.inputAudioSeconds);
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

/** What one request's reference media costs under one offer: its prices, and the counts charged. */
export interface InputMediaTerms {
  readonly supplier: InputMediaPrices;
  readonly customer: InputMediaPrices;
  /** What is held, and at most what is charged: free images are taken off here and nowhere else. */
  readonly counts: InputMediaCounts | undefined;
  /** The images sent, stated only where the offer takes some free; the job then settles the images held (lane/video-jobs.ts). */
  readonly imagesUploaded?: number;
}

/**
 * `quote`'s terms for the reference media of one request: the one place they are worked out, for the hold and for the
 * evidence the job settles with. Null when the offer prices none, undefined for a price that is invalid. `unpriced` when
 * the offer prices reference video by resolution and has no price for this one: never another resolution's.
 */
export function inputMediaTermsOf(
  quote: SupplierQuote,
  feeBps: number,
  request: Pick<VideoPricingContext, "inputMedia" | "explicitResolution" | "inferredResolution">,
): InputMediaTerms | { readonly unpriced: string } | null | undefined {
  const { inputVideoSecondPrices: table, inputImagesFree: free } = quote.media;
  let priced = quote;
  if (table !== undefined && request.inputMedia.inputVideos > 0) {
    const resolution = request.explicitResolution ?? request.inferredResolution;
    const rate = resolution === null ? quote.media.inputUnitPrices?.input_video_seconds : Object.hasOwn(table, resolution) ? table[resolution as keyof typeof table] : undefined;
    if (rate === undefined) return { unpriced: resolution ?? "no resolution" };
    priced = { ...quote, media: { ...quote.media, inputUnitPrices: { ...quote.media.inputUnitPrices, input_video_seconds: rate } } };
  }
  const prices = inputMediaPricesOf(priced, feeBps);
  if (prices === undefined || prices === null) return prices;
  const uploaded = request.inputMedia.inputImages;
  if (free === undefined) return { ...prices, counts: videoInputMediaHoldBounds(request.inputMedia, prices.customer) };
  return { ...prices, counts: videoInputMediaHoldBounds({ ...request.inputMedia, inputImages: Math.max(0, uploaded - free) }, prices.customer), ...(uploaded > 0 ? { imagesUploaded: uploaded } : {}) };
}

/**
 * `quote`'s per-input-image surcharge terms for one `open_ai_image_edits` request: the one place they are worked out,
 * for route intake, credit hold sizing, failover bound checks, and settlement evidence.
 * - Returns `null` when the offer sets no `input_unit_prices` (and no `input_images_free`).
 * - Returns `undefined` on any invalid or forbidden state (non-image keys `input_video_seconds`/`input_audio_seconds`,
 *   `input_images_free` without `input_unit_prices.input_images`, `input_unit_prices` on a token-billed offer without
 *   `unit_prices`, or invalid/overflowing price or free count).
 */
export function imageEditInputMediaTermsOf(
  quote: SupplierQuote,
  feeBps: number,
  inputImages: number,
): InputMediaTerms | null | undefined {
  if (!Number.isSafeInteger(inputImages) || inputImages < 0) return undefined;
  if (quote.media.inputVideoSecondPrices !== undefined) return undefined;
  const rawMap = quote.media.inputUnitPrices;
  const free = quote.media.inputImagesFree;
  if (rawMap === undefined) {
    return free !== undefined ? undefined : null;
  }
  if (rawMap.input_video_seconds != null || rawMap.input_audio_seconds != null) {
    return undefined;
  }
  if (rawMap.input_images == null) {
    return free !== undefined ? undefined : null;
  }
  if (!Object.hasOwn(quote.media.unitPrices, "*")) {
    return undefined;
  }
  if (free !== undefined && (!Number.isSafeInteger(free) || free < 1 || free > MAX_INPUT_IMAGES_FREE)) {
    return undefined;
  }
  const prices = inputMediaPricesOf(quote, feeBps);
  if (prices === undefined || prices === null) return prices;
  const billable = free === undefined ? inputImages : Math.max(0, inputImages - free);
  const counts: InputMediaCounts | undefined = billable > 0 ? { input_images: BigInt(billable) } : undefined;
  return {
    ...prices,
    counts,
    ...(free !== undefined && inputImages > 0 ? { imagesUploaded: inputImages } : {}),
  };
}

/**
 * Single-candidate composite hold (`outputHold + inputMediaHold`) checked against `ceiling`.
 * Shared by `videoReservationOf`, `imageEditReservationOf`, and failover bound checks so hold sizing and
 * failover enforce the exact same integer arithmetic.
 */
export function candidateOutputAndInputHold(
  bound: Bound,
  candidate: {
    readonly rate: CustomerRate;
    readonly cacheTtlAsRequested: boolean;
  },
  terms: InputMediaTerms | { readonly unpriced: string } | null | undefined,
  ceiling: bigint,
): { readonly ok: true; readonly total: bigint } | { readonly ok: false; readonly reason: "quote_unavailable" | "cost_ceiling" } {
  if (terms === undefined || (terms !== null && "unpriced" in terms)) return { ok: false, reason: "quote_unavailable" };
  const cBound = includeRate(rateBound(UNDECODED), candidate.rate, candidate.cacheTtlAsRequested);
  let inputHold = 0n;
  if (terms !== null) {
    const imCharge = inputMediaChargeOf(terms.counts, terms.customer);
    if (imCharge === undefined) return { ok: false, reason: "cost_ceiling" };
    inputHold = imCharge;
  }
  let outputHold: bigint;
  try {
    const allZeroOutput = cBound.input === 0n && cBound.output === 0n && cBound.unit === 0n;
    outputHold = allZeroOutput && inputHold > 0n ? 0n : reservation(bound, { input: cBound.input, output: cBound.output, unit: cBound.unit }, ceiling);
  } catch {
    return { ok: false, reason: "cost_ceiling" };
  }
  const total = outputHold + inputHold;
  if (total > ceiling) return { ok: false, reason: "cost_ceiling" };
  return { ok: true, total: total > 1n ? total : 1n };
}

/**
 * Per-candidate worst-case total reservation for a video request (`max(candidateOutputHold + candidateInputMediaHold)`
 * across passing candidates), avoiding over-holding from combining one candidate's output rate with a different
 * candidate's input-media surcharge.
 */
export function videoReservationOf(
  bound: Bound,
  request: Pick<VideoPricingContext, "inputMedia" | "explicitResolution" | "inferredResolution">,
  candidates: readonly {
    readonly quote: SupplierQuote;
    readonly rate: CustomerRate;
    readonly cacheTtlAsRequested: boolean;
  }[],
  platformFeeBps: number,
  ceiling: bigint,
): { readonly ok: true; readonly reserved: bigint } | { readonly ok: false; readonly reason: "quote_unavailable" | "cost_ceiling" } {
  let maxTotal = 0n;
  for (const c of candidates) {
    const terms = inputMediaTermsOf(c.quote, platformFeeBps, request);
    const calc = candidateOutputAndInputHold(bound, c, terms, ceiling);
    if (!calc.ok) return calc;
    if (calc.total > maxTotal) maxTotal = calc.total;
  }
  return { ok: true, reserved: maxTotal };
}

/**
 * Per-candidate worst-case total reservation for an `open_ai_image_edits` request
 * (`max(candidateOutputHold + candidateInputImageHold)` across passing candidates).
 */
export function imageEditReservationOf(
  bound: Bound,
  inputImages: number,
  candidates: readonly {
    readonly quote: SupplierQuote;
    readonly rate: CustomerRate;
    readonly cacheTtlAsRequested: boolean;
  }[],
  platformFeeBps: number,
  ceiling: bigint,
): { readonly ok: true; readonly reserved: bigint } | { readonly ok: false; readonly reason: "quote_unavailable" | "cost_ceiling" } {
  let maxTotal = 0n;
  for (const c of candidates) {
    const terms = imageEditInputMediaTermsOf(c.quote, platformFeeBps, inputImages);
    const calc = candidateOutputAndInputHold(bound, c, terms, ceiling);
    if (!calc.ok) return calc;
    if (calc.total > maxTotal) maxTotal = calc.total;
  }
  return { ok: true, reserved: maxTotal };
}

/** Total micro-USD charge for composite video input-media counts at `prices`; undefined on missing price or overflow. */
export function inputMediaChargeOf(counts: InputMediaCounts | undefined, prices: InputMediaPrices | undefined): bigint | undefined {
  if (counts === undefined) return 0n;
  let total = 0n;
  for (const kind of EVIDENCE_INPUT_MEDIA_KINDS) {
    const count = counts[kind];
    if (count === undefined || count === 0n) continue;
    const rate = prices?.[kind];
    if (rate === undefined) return undefined;
    const part = count * rate;
    if (part > I64_MAX || total + part > I64_MAX) return undefined;
    total += part;
  }
  return total;
}

const I64_MAX = 0x7fff_ffff_ffff_ffffn;

/**
 * The input side and the output side of a charge billed by tokens, each a whole micro-USD rounded up on its own,
 * whose sum the charge is: a text charge's two parts (gray-ledger `usage_cost_parts`; text usage has no units), and
 * what @gray/protocol `tokenSides` gives of any other charge billed by tokens.
 */
export interface TokenSides {
  readonly input: bigint;
  readonly output: bigint;
}

/** The two sides as a request's record keeps them (`RequestRecord.chargedInputMicrousd`, `chargedOutputMicrousd`). */
export interface RecordedSides {
  readonly input: number;
  readonly output: number;
}

/**
 * What a settled charge's record keeps of its two sides: the sides, or none; and whether none is a `mismatch`, a
 * charge billed by tokens whose sides are missing or are not the settled charge, which the request path alerts on
 * (`chargeSidesMismatch`).
 */
export interface SettledSides {
  readonly sides: RecordedSides | null;
  readonly mismatch: boolean;
}

/**
 * The two sides the record of a settled charge keeps (docs/effective-prices.md): `sides` as safe integers, when they
 * add up to `amount`, the charge the shard settled. None for a charge billed by units, which `unit` names and which
 * has none. None too, as a mismatch, for a charge billed by tokens (no `unit`) whose sides are missing, do not add up
 * to the settled amount or are past the safe integers: a record never states two sides that are not its charge. The
 * shard settles the amount it is sent (@gray/account rules.ts) and a token charge is priced as its two sides, so a
 * mismatch is a fault of Gray's own to look into, not a state to expect.
 */
export function recordedSides(sides: TokenSides | null, amount: number, unit: string | null, extraMicrousd = 0n): SettledSides {
  if (sides === null) return { sides: null, mismatch: unit === null };
  const input = safeAmount(sides.input);
  const output = safeAmount(sides.output);
  const extra = safeAmount(extraMicrousd);
  return input === undefined || output === undefined || extra === undefined || input + output + extra !== amount ? { sides: null, mismatch: true } : { sides: { input, output }, mismatch: false };
}

/**
 * The alert line of a settled token charge whose two sides are missing or are not that charge (`recordedSides`): the
 * request, the endpoint that served it, the charge as settled and the two sides as priced (null when there were none),
 * as text since they may be past 2^53. Amounts and ids only, so a lane says the same line (`laneSafeLog` finds nothing
 * to drop).
 */
export function chargeSidesMismatch(requestId: string, endpoint: string, sides: TokenSides | null, amount: number): Record<string, unknown> {
  return {
    level: "alert",
    event: "charge_sides_mismatch",
    request_id: requestId,
    endpoint,
    charged_microusd: amount,
    input_microusd: sides === null ? null : String(sides.input),
    output_microusd: sides === null ? null : String(sides.output),
  };
}

/**
 * The two sides of a charge priced from its evidence (apis/settle.ts `settle`: @gray/ledger-keys `usageCost` of the
 * evidence's usage at its customer rates, which gives the sum alone): the same usage at the same rates through
 * @gray/protocol's copy of the arithmetic, which gives the parts. Null for a charge billed by units, which the evidence
 * names, and for an amount the ledger refuses.
 */
export function evidenceSides(evidence: FinalizationEvidence): TokenSides | null {
  const r = customerRates(evidence);
  const parts = counterCostParts(evidence.usage, {
    input: r.input,
    cacheRead: r.cache_read,
    cacheWrite: r.cache_write,
    cacheWrite1h: r.cache_write_1h,
    output: r.output,
    imageInput: r.image_input,
    audioInput: r.audio_input,
    imageOutput: r.image_output,
    audioOutput: r.audio_output,
    unit: r.unit,
  });
  return parts === undefined ? null : tokenSides(parts, evidence.unit);
}

/**
 * `usage_cost_parts`: uncached input, cache reads, default (5-minute) cache writes and 1-hour cache writes
 * at their own rates, rounded up together to a whole micro-USD, and output rounded up on its own.
 * Undefined where gray-ledger refuses the amount: cache subsets larger than their totals, or a sum
 * outside i64.
 */
export function usageCostParts(tokens: BilledTokens<bigint>, rates: TextRates): TokenSides | undefined {
  const uncached = tokens.input - tokens.cache_read - tokens.cache_write;
  const defaultWrites = tokens.cache_write - tokens.cache_write_1h;
  if (uncached < 0n || defaultWrites < 0n) return undefined;
  const input = uncached * rates.input + tokens.cache_read * rates.cacheRead + defaultWrites * rates.cacheWrite + tokens.cache_write_1h * rates.cacheWrite1h;
  const output = tokens.output * rates.output;
  const ceil = (micro: bigint) => (micro + 999_999n) / 1_000_000n;
  const parts = { input: ceil(input), output: ceil(output) };
  return parts.input + parts.output > I64_MAX ? undefined : parts;
}

/** `usage_cost`: the charge, the sum of its two sides (`usageCostParts`); undefined where gray-ledger refuses the amount. */
export function usageCost(tokens: BilledTokens<bigint>, rates: TextRates): bigint | undefined {
  const parts = usageCostParts(tokens, rates);
  return parts === undefined ? undefined : parts.input + parts.output;
}

/** A micro-USD amount as the account shards take it: a safe integer (docs/cloudflare-native.md 6.2); undefined beyond. */
export function safeAmount(amount: bigint): number | undefined {
  return amount >= 0n && amount <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(amount) : undefined;
}
