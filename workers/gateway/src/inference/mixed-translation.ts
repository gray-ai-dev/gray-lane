/**
 * Single-owner lazy cross-protocol translation pool for unified mixed-protocol ranking (2026-12-21).
 *
 * Keeps at most one translated `Translation` and `Prepared` alive at any instant (LRU-1 eviction):
 * - When a native route wins `plan[0]` (including every `<= 3%` tie-breaker win), zero translations run and
 *   zero translated bytes are allocated on the hot path.
 * - When a translated route wins `plan[0]`, only that one upstream protocol is translated before `admitHold`,
 *   with exact `PromptUnits`, `outputCap`, `capable`, and `trust_request` validation.
 * - During pre-commit failover, switching protocols evicts the previous `Translation` (`releaseRequest()`) before
 *   materializing the next one, verifying `within` against the admitted hold's rate bound and input-cost budget.
 */
import { ApiError } from "@gray/errors";
import { storesContinuation } from "@gray/continuation";
import { type BilledInput, type RateBound, type Sizing, priceTokens, reserveInput, reserveRequestInput, within } from "@gray/holds";
import { BodyScanTrapError, type Json } from "@gray/json";
import { jsonLen, requestLimit } from "@gray/limits";
import {
  type BodyLayout,
  type CanonicalRequest,
  type ClientBody,
  NO_PRICING_FEATURES,
  Overlay,
  type PromptUnits,
  type Protocol,
  ProtocolError,
  RESERVED_PROMPT_OVERHEAD_TOKENS,
  Refusal,
  type RequestedPricingFeatures,
  type TranslatedRequest,
  attemptOverlay,
  checkRequest,
  locateMembers,
  translateRequest,
} from "@gray/protocol";
import { TRANSLATION_NATIVE_SAVINGS_THRESHOLD, effectiveWorkloadForRoute, type MaxPrice, type Workload, workloadCost } from "@gray/routing";
import { TRANSLATED_BODY_MAX_BYTES, Translation, admissionOutputCap, upstreamContract } from "@gray/translation";
import { billedInputForTarget, billedInputOf } from "../billed.ts";
import { GateCapacity, type GateVerdict } from "../gate.ts";
import { gatewayMemoryCapacityError } from "../lane/body-limits.ts";
import type { ParsedRequest } from "../parse.ts";
import { type Priced, type PricedOut, type Route, capable, holdRateOf, priceRoutes, routePrice } from "../routes.ts";
import type { GatewaySnapshot, RouteRecord } from "../snapshot.ts";
import { promptUnits } from "./request-body.ts";
import { type SizingRun, pricingOptionsFor } from "./sizing.ts";
import type { RunCore } from "./state.ts";
import type { Dispatch, Prepared } from "./types.ts";

/** Component-wise maximum of non-empty per-protocol `RateBound`s for a mixed-protocol hold. */
export function mergeRateBounds(bounds: readonly RateBound[]): RateBound {
  if (bounds.length === 1) return bounds[0]!;
  let input = 0n;
  let output = 0n;
  let unit = 0n;
  let requestInput = 0n;
  let cacheRead = 0n;
  let cacheWrite = false;
  let cacheWrite1h = false;
  let media = false;
  let unaskedWrite = false;
  for (const b of bounds) {
    if (b.input > input) input = b.input;
    if (b.output > output) output = b.output;
    if (b.unit > unit) unit = b.unit;
    if (b.requestInput > requestInput) requestInput = b.requestInput;
    if (b.cacheRead > cacheRead) cacheRead = b.cacheRead;
    if (b.billed.cacheWrite) cacheWrite = true;
    if (b.billed.cacheWrite1h) cacheWrite1h = true;
    if (b.billed.media) media = true;
    if (b.billed.unaskedWrite) unaskedWrite = true;
  }
  return { input, output, unit, requestInput, cacheRead, billed: { cacheWrite, cacheWrite1h, media, unaskedWrite } };
}

export type MixedPriceResult =
  | {
      readonly ok: true;
      readonly routes: Route[];
      readonly bound: RateBound;
      readonly toolReserve: bigint;
      readonly unpriced: readonly RouteRecord[];
      readonly billedByProto: Map<Protocol, BilledInput>;
      /** Priced routes that lost cross-protocol `endpointId` dedup and can be restored if the winning protocol is rejected (e.g., lossy translation). */
      readonly shadowed: readonly Route[];
    }
  | Exclude<Priced, { readonly ok: true }>;

/**
 * Prices mixed-protocol routes per upstream protocol without constructing translated bodies, deduplicates any
 * `endpointId` that appears on multiple protocols (preferring native within the 3% tie-breaker margin so `orderPlan`,
 * `Dispatcher`, and `Sessions` always see unique endpoint ids), and merges per-protocol rate bounds.
 */
export function priceMixedRoutes(input: {
  readonly run: SizingRun;
  readonly snapshot: GatewaySnapshot;
  readonly canonical: CanonicalRequest;
  readonly parsedValue: Json;
  readonly records: readonly RouteRecord[];
  readonly clientProtocol: Protocol;
  readonly nativeBilled: BilledInput;
  readonly feeBps: number;
  readonly maxPrice: MaxPrice | null;
  readonly nativeUnits: PromptUnits | null;
  readonly nativeFeatures: RequestedPricingFeatures;
  readonly nativeCompacts: boolean;
  readonly workload: Workload;
  readonly targetOrder: readonly Protocol[];
  readonly billedByProto?: ReadonlyMap<Protocol, BilledInput>;
  readonly estimatedInputTokens?: bigint;
}): MixedPriceResult {
  const {
    run,
    snapshot,
    canonical,
    parsedValue,
    records,
    clientProtocol,
    nativeBilled,
    feeBps,
    maxPrice,
    nativeUnits,
    nativeFeatures,
    nativeCompacts,
    workload,
    targetOrder,
  } = input;
  const groups = new Map<Protocol, RouteRecord[]>();
  for (const r of records) {
    let list = groups.get(r.protocol);
    if (list === undefined) {
      list = [];
      groups.set(r.protocol, list);
    }
    list.push(r);
  }
  const orderedProtos: Protocol[] = [];
  if (groups.has(clientProtocol)) orderedProtos.push(clientProtocol);
  for (let i = 0; i < targetOrder.length; i += 1) {
    const p = targetOrder[i]!;
    if (p !== clientProtocol && groups.has(p)) orderedProtos.push(p);
  }
  if (orderedProtos.length < groups.size) {
    for (const p of groups.keys()) {
      if (!orderedProtos.includes(p)) orderedProtos.push(p);
    }
  }

  const billedByProto = new Map<Protocol, BilledInput>();
  const keptByProto = new Map<Protocol, { routes: Route[]; bound: RateBound; toolReserve: bigint }>();
  const unpriced: RouteRecord[] = [];
  const pricedOut: PricedOut<RouteRecord>[] = [];
  let firstError: Exclude<MixedPriceResult, { readonly ok: true }> | null = null;

  for (const proto of orderedProtos) {
    const group = groups.get(proto)!;
    const isNative = proto === clientProtocol;
    const billed = isNative
      ? nativeBilled
      : (input.billedByProto?.get(proto) ?? billedInputForTarget(proto, canonical, parsedValue));
    billedByProto.set(proto, billed);
    const features = isNative
      ? nativeFeatures
      : nativeFeatures.serviceTier === null
        ? NO_PRICING_FEATURES
        : { ...NO_PRICING_FEATURES, serviceTier: nativeFeatures.serviceTier };
    const compacts = isNative ? nativeCompacts : false;
    const priced = priceRoutes(
      group,
      billed,
      feeBps,
      maxPrice,
      pricingOptionsFor(run, snapshot, canonical.model, group, nativeUnits, features, compacts, proto, input.estimatedInputTokens),
    );
    if (!priced.ok) {
      if (priced.code === "routing_max_price_excluded_all" && priced.pricedOut !== undefined) pricedOut.push(...priced.pricedOut);
      firstError ??= priced;
      continue;
    }
    if (priced.unpriced !== undefined) unpriced.push(...priced.unpriced);
    keptByProto.set(proto, { routes: priced.routes, bound: priced.bound, toolReserve: priced.toolReserve });
  }

  if (keptByProto.size === 0) {
    if (pricedOut.length > 0) return { ok: false, status: 400, code: "routing_max_price_excluded_all", pricedOut };
    return firstError ?? { ok: false, status: 503, code: "supplier_quote_unavailable" };
  }

  // Fast path: when only one protocol survived pricing, there can be no cross-protocol endpoint duplicates.
  if (keptByProto.size === 1) {
    const only = keptByProto.values().next().value!;
    return { ok: true, routes: only.routes, bound: only.bound, toolReserve: only.toolReserve, unpriced, billedByProto, shadowed: [] };
  }

  // Deduplicate endpoints appearing across multiple protocols: only compute workload costs when an endpointId
  // actually collides across protocols (preferring native within the exact 3% tie-breaker margin).
  const effectiveCostOf = (r: Route): number => {
    const raw = workloadCost(routePrice(r.rate), effectiveWorkloadForRoute(workload, r.record.protocol, clientProtocol));
    return r.record.protocol === clientProtocol ? raw : raw / (1 - TRANSLATION_NATIVE_SAVINGS_THRESHOLD);
  };
  const winnerByEndpoint = new Map<string, Route>();
  const shadowed: Route[] = [];
  let hadDuplicate = false;
  for (const proto of orderedProtos) {
    const entry = keptByProto.get(proto);
    if (entry === undefined) continue;
    for (const r of entry.routes) {
      const prev = winnerByEndpoint.get(r.record.endpointId);
      if (prev === undefined) {
        winnerByEndpoint.set(r.record.endpointId, r);
      } else {
        hadDuplicate = true;
        const prevCost = effectiveCostOf(prev);
        const curCost = effectiveCostOf(r);
        const epsilon = 1e-12 * Math.max(1, Math.abs(prevCost), Math.abs(curCost));
        // `orderedProtos` visits native (rank 0) then `targetOrder`, so `prev` always has strictly better rank;
        // replace `prev` only when `r` is strictly cheaper beyond floating-point epsilon.
        if (curCost < prevCost - epsilon) {
          shadowed.push(prev);
          winnerByEndpoint.set(r.record.endpointId, r);
        } else {
          shadowed.push(r);
        }
      }
    }
  }

  if (!hadDuplicate) {
    const routes: Route[] = [];
    const bounds: RateBound[] = [];
    let toolReserve = 0n;
    for (const proto of orderedProtos) {
      const entry = keptByProto.get(proto);
      if (entry === undefined) continue;
      routes.push(...entry.routes);
      bounds.push(entry.bound);
      if (entry.toolReserve > toolReserve) toolReserve = entry.toolReserve;
    }
    return { ok: true, routes, bound: mergeRateBounds(bounds), toolReserve, unpriced, billedByProto, shadowed: [] };
  }

  // Re-bound surviving deduplicated records per protocol so a dropped duplicate never inflates the hold bound.
  const dedupByProto = new Map<Protocol, RouteRecord[]>();
  for (const route of winnerByEndpoint.values()) {
    let list = dedupByProto.get(route.record.protocol);
    if (list === undefined) {
      list = [];
      dedupByProto.set(route.record.protocol, list);
    }
    list.push(route.record);
  }
  const routes: Route[] = [];
  const bounds: RateBound[] = [];
  let toolReserve = 0n;
  for (const proto of orderedProtos) {
    const list = dedupByProto.get(proto);
    if (list === undefined || list.length === 0) continue;
    const isNative = proto === clientProtocol;
    const billed = billedByProto.get(proto)!;
    const priced = priceRoutes(
      list,
      billed,
      feeBps,
      maxPrice,
      pricingOptionsFor(run, snapshot, canonical.model, list, nativeUnits, isNative ? nativeFeatures : NO_PRICING_FEATURES, isNative ? nativeCompacts : false, proto, input.estimatedInputTokens),
    );
    if (!priced.ok) continue;
    routes.push(...priced.routes);
    bounds.push(priced.bound);
    if (priced.toolReserve > toolReserve) toolReserve = priced.toolReserve;
  }
  if (routes.length === 0) return { ok: false, status: 503, code: "supplier_quote_unavailable" };
  return { ok: true, routes, bound: mergeRateBounds(bounds), toolReserve, unpriced, billedByProto, shadowed };
}

export type MaterializeResult =
  | {
      readonly ok: true;
      readonly translation: Translation;
      readonly cap: number | null;
      readonly translationCap: bigint | null;
      readonly units: PromptUnits | null;
      readonly verdict: GateVerdict | null;
    }
  | {
      readonly ok: false;
      readonly allTranslated: boolean;
      readonly bodyLimit?: true;
      readonly memoryCapacity?: true;
    };

export interface AdmittedSizingSnapshot {
  readonly defaultCap: boolean;
  readonly writeCap: boolean;
  readonly outputCap: number;
  readonly heldOutput: bigint;
  readonly inputBound: bigint | undefined;
  readonly inputCost: bigint | undefined;
  readonly inputKind: Sizing["inputKind"];
  readonly appendReserve: bigint;
}

export interface PreparedAttemptState {
  readonly prepared: Prepared;
  readonly translation: Translation | null;
  readonly translationCap: bigint | null;
}

export class MixedTranslationPool {
  readonly client: Protocol;
  readonly model: string;
  readonly stream: boolean;
  readonly pathModel: string | undefined;
  readonly parsed: ParsedRequest;
  readonly canonical: CanonicalRequest;
  readonly sourceValue: Json;
  readonly sourceCanonical: CanonicalRequest;
  readonly maxBodyBytes: bigint;
  readonly nativeBilled: BilledInput;
  readonly billedByProto: Map<Protocol, BilledInput>;
  readonly targetOrder: readonly Protocol[];
  /** Rejects translated targets whose `translateRequest` drops any request field (set when native routes exist). */
  readonly requireLossless: boolean;
  /** Priced routes shadowed by cross-protocol `endpointId` dedup, restored if the winning protocol is stripped. */
  shadowedRoutes: readonly Route[];

  private requestChecked = false;
  requestUntranslatable = false;
  private readonly rejected = new Set<Protocol>();

  private activeProto: Protocol | null = null;
  private activeTranslation: Translation | null = null;
  private activeCap: bigint | null = null;
  private activeUnits: PromptUnits | null = null;
  private activePrepared: Prepared | null = null;
  private activeTrustVerdict: GateVerdict | null = null;
  private nativePrepared: Prepared | null = null;
  private lastToolIdsProto: Protocol | null = null;
  private admitted: AdmittedSizingSnapshot | null = null;

  constructor(input: {
    readonly client: Protocol;
    readonly model: string;
    readonly stream: boolean;
    readonly pathModel: string | undefined;
    readonly parsed: ParsedRequest;
    readonly canonical: CanonicalRequest;
    readonly sourceValue?: Json;
    readonly sourceCanonical?: CanonicalRequest;
    readonly maxBodyBytes: bigint;
    readonly nativeBilled: BilledInput;
    readonly billedByProto: Map<Protocol, BilledInput>;
    readonly targetOrder: readonly Protocol[];
    readonly requireLossless?: boolean;
    readonly shadowedRoutes?: readonly Route[];
  }) {
    this.client = input.client;
    this.model = input.model;
    this.stream = input.stream;
    this.pathModel = input.pathModel;
    this.parsed = input.parsed;
    this.canonical = input.canonical;
    this.sourceValue = input.sourceValue ?? input.parsed.value;
    this.sourceCanonical = input.sourceCanonical ?? input.canonical;
    this.maxBodyBytes = input.maxBodyBytes;
    this.nativeBilled = input.nativeBilled;
    this.billedByProto = input.billedByProto;
    this.targetOrder = input.targetOrder;
    this.requireLossless = input.requireLossless === true;
    this.shadowedRoutes = input.shadowedRoutes ?? [];
  }

  /** Effective `BilledInput` for `protocol` (exact post-translation once materialized, zero-alloc estimate before). */
  billedFor(protocol: Protocol): BilledInput {
    if (protocol === this.client) return this.nativeBilled;
    let b = this.billedByProto.get(protocol);
    if (b === undefined) {
      b = billedInputForTarget(protocol, this.sourceCanonical, this.sourceValue);
      this.billedByProto.set(protocol, b);
    }
    return b;
  }

  /** Whether `route`'s conservative hold rate fits within the admitted mixed hold's `RateBound` under `route.record.protocol`'s billing flags. */
  withinAdmittedBound(route: Route, bound: RateBound): boolean {
    return within(holdRateOf(route), { ...bound, billed: this.billedFor(route.record.protocol) }, route.record.cacheTtlAsRequested);
  }

  /** Whether `protocol` was already rejected for this request. */
  isRejected(protocol: Protocol): boolean {
    if (protocol === this.client) return false;
    return this.requestUntranslatable || this.rejected.has(protocol);
  }

  /** Marks `protocol` rejected and releases it if currently active. */
  rejectProtocol(protocol: Protocol): void {
    if (protocol === this.client) return;
    this.rejected.add(protocol);
    if (this.activeProto === protocol) this.releaseActive();
  }

  /** Records the admitted hold sizing parameters so lazily materialized failover protocols apply identical caps and bounds. */
  noteAdmittedSizing(snapshot: AdmittedSizingSnapshot): void {
    this.admitted = snapshot;
  }

  /** Lazily materializes and caches at most ONE active `Translation` (LRU-1 eviction). */
  materialize(run: RunCore, upstream: Protocol, options?: { readonly applyAdmittedCap?: boolean }): MaterializeResult {
    if (this.activeProto === upstream && this.activeTranslation !== null) {
      const capRes = admissionOutputCap(this.canonical.max_output_tokens, this.activeTranslation.outputCap);
      return {
        ok: true,
        translation: this.activeTranslation,
        cap: capRes.ok ? capRes.cap : this.canonical.max_output_tokens,
        translationCap: this.activeCap,
        units: this.activeUnits,
        verdict: this.activeTrustVerdict,
      };
    }
    if (this.requestUntranslatable) return { ok: false, allTranslated: true };
    if (this.rejected.has(upstream)) return { ok: false, allTranslated: false };

    // Strict LRU-1: drop any previous translated body before allocating the next one.
    this.releaseActive();

    const sourceBody = run.facts.toolIds?.forTranslation(this.client, this.sourceValue) ?? this.sourceValue;
    if (!this.requestChecked) {
      this.requestChecked = true;
      try {
        checkRequest(this.client, sourceBody, this.pathModel);
      } catch (error) {
        if (error instanceof Refusal) {
          this.requestUntranslatable = true;
          return { ok: false, allTranslated: true };
        }
        throw error;
      }
    }

    let translated: TranslatedRequest;
    try {
      translated = translateRequest(this.client, upstream, sourceBody, this.pathModel, this.stream);
    } catch (error) {
      if (error instanceof Refusal) {
        this.rejected.add(upstream);
        return { ok: false, allTranslated: false };
      }
      throw error;
    }

    // Unified mixed-protocol ranking only moves a request onto a translated route when translation is strictly
    // lossless (`dropped.length === 0`); lossy translation stays a last resort for outage or price-overflow fallback.
    if (this.requireLossless && translated.dropped.length > 0) {
      this.rejected.add(upstream);
      return { ok: false, allTranslated: false };
    }

    let contract: CanonicalRequest;
    try {
      contract = upstreamContract(upstream, this.model, translated.body, this.stream);
    } catch (error) {
      if (error instanceof ProtocolError) {
        this.rejected.add(upstream);
        return { ok: false, allTranslated: false };
      }
      throw error;
    }

    const bodyBytes = jsonLen(translated.body);
    const apiLimit = requestLimit(upstream);
    const ceiling = this.maxBodyBytes ?? TRANSLATED_BODY_MAX_BYTES;
    const limit = apiLimit < ceiling ? apiLimit : ceiling;
    if (bodyBytes > limit) {
      this.rejected.add(upstream);
      return { ok: false, allTranslated: false, bodyLimit: true };
    }

    const capRes = admissionOutputCap(this.canonical.max_output_tokens, translated.outputCap);
    if (!capRes.ok) {
      this.rejected.add(upstream);
      return { ok: false, allTranslated: false };
    }

    const translation = new Translation(this.client, upstream, translated, bodyBytes, contract);
    translation.noteClientHeaders(run.request.headers);
    // Measured before Gray writes its own output cap, as a native body is: the hold covers what the client sent,
    // and measuring the cap's few bytes would put the body it was sized for past its own hold (`prepareForRoute`).
    const units = promptUnits(translation.upstream, translation.body, this.model);

    let translationCap: bigint | null = null;
    if (options?.applyAdmittedCap === true && this.admitted !== null) {
      const applied = this.applyCapToTranslation(translation, this.admitted);
      if (!applied.ok) {
        translation.releaseRequest();
        this.rejected.add(upstream);
        return { ok: false, allTranslated: false };
      }
      translationCap = applied.translationCap;
    }

    let verdict: GateVerdict;
    try {
      verdict = run.deps.gate.inspectRequest({ request: translation.contract, body: translation.body }, false);
    } catch (error) {
      translation.releaseRequest();
      if (error instanceof GateCapacity) {
        return { ok: false, allTranslated: false, memoryCapacity: true };
      }
      throw error;
    }
    if (!verdict.ok) {
      translation.releaseRequest();
      this.rejected.add(upstream);
      return { ok: false, allTranslated: false };
    }

    this.billedByProto.set(upstream, billedInputOf(translation.contract, translation.body));
    this.activeProto = upstream;
    this.activeTranslation = translation;
    this.activeCap = translationCap;
    this.activeUnits = units;
    this.activePrepared = null;
    this.activeTrustVerdict = verdict;

    return { ok: true, translation, cap: capRes.cap, translationCap, units, verdict };
  }

  /** Applies the admission/refit output cap to the currently active `Translation` and refreshes its contract. */
  applySizingCap(sizing: Pick<Sizing, "defaultCap" | "writeCap" | "outputCap" | "heldOutput">):
    | { readonly ok: true; readonly written: boolean; readonly effectiveOutputCap: number; readonly translationCap: bigint | null }
    | { readonly ok: false; readonly error: ApiError } {
    if (this.activeTranslation === null) {
      return { ok: true, written: sizing.defaultCap && sizing.writeCap, effectiveOutputCap: sizing.outputCap, translationCap: null };
    }
    const applied = this.applyCapToTranslation(this.activeTranslation, sizing);
    if (!applied.ok) return applied;
    this.activeCap = applied.translationCap;
    this.activePrepared = null;
    return applied;
  }

  private applyCapToTranslation(
    translation: Translation,
    sizing: Pick<Sizing, "defaultCap" | "writeCap" | "outputCap" | "heldOutput">,
  ):
    | { readonly ok: true; readonly written: boolean; readonly effectiveOutputCap: number; readonly translationCap: bigint | null }
    | { readonly ok: false; readonly error: ApiError } {
    const written = sizing.defaultCap && sizing.writeCap;
    let translationCapWritten = written;
    let effectiveOutputCap = sizing.outputCap;
    let translationCap: bigint | null = null;
    const heldCap = Number(sizing.heldOutput > 4_294_967_295n ? 4_294_967_295n : sizing.heldOutput);
    const placeholderExceedsHold =
      sizing.defaultCap &&
      !written &&
      translation.upstream === "anthropic_messages" &&
      typeof translation.body.max_tokens === "bigint" &&
      translation.body.max_tokens > BigInt(heldCap);
    if (written) {
      translation.writeOutputCap(sizing.outputCap);
      translationCap = BigInt(sizing.outputCap);
    } else if (placeholderExceedsHold) {
      translation.writeOutputCap(heldCap);
      translationCap = BigInt(heldCap);
      translationCapWritten = true;
      effectiveOutputCap = heldCap;
    }
    const stated = !sizing.defaultCap || translationCapWritten ? effectiveOutputCap : null;
    const refreshed = translation.refreshContract(this.model, this.stream, stated);
    if (refreshed !== null) return { ok: false, error: refreshed };
    return { ok: true, written: translationCapWritten, effectiveOutputCap, translationCap };
  }

  /** Builds or retrieves the `Prepared` payload for `route`, checking capability and hold bounds for translated failover. */
  prepareForRoute(
    run: RunCore,
    o: Dispatch,
    route: Route,
    buildNative: () => Prepared,
  ): { readonly ok: true; readonly state: PreparedAttemptState } | { readonly ok: false; readonly skipLabel: string; readonly memoryError?: ApiError } {
    const targetProto = route.record.protocol;
    if (targetProto === this.client) {
      if (this.nativePrepared === null) this.nativePrepared = buildNative();
      const local = attemptOverlay(this.nativePrepared.protocol, o.canonical.stream, this.nativePrepared.value, this.nativePrepared.overlay, "");
      if (typeof local === "string") return { ok: false, skipLabel: "route_ineligible" };
      return { ok: true, state: { prepared: this.nativePrepared, translation: null, translationCap: null } };
    }

    const mat = this.materialize(run, targetProto, { applyAdmittedCap: true });
    if (!mat.ok) {
      if (mat.memoryCapacity === true) {
        return { ok: false, skipLabel: "gateway_capacity", memoryError: gatewayMemoryCapacityError() };
      }
      return { ok: false, skipLabel: mat.bodyLimit === true ? "request_body_limit" : "translation_refused" };
    }
    if (!capable(route.record, mat.translation.contract, false)) {
      return { ok: false, skipLabel: "route_ineligible" };
    }
    if (!this.withinAdmittedBound(route, o.bound)) {
      return { ok: false, skipLabel: "price_above_bound" };
    }
    // Verify the translated body's input token bound is covered by the admitted hold.
    if (this.admitted !== null && this.admitted.inputBound !== undefined && this.admitted.inputKind !== "window" && this.admitted.inputKind !== "unbounded") {
      const tBound = mat.units?.bodyBound();
      if (tBound === undefined) return { ok: false, skipLabel: "price_above_bound" };
      if (tBound > this.admitted.inputBound) {
        const extra = BigInt(run.facts.toolIds?.resolution.extraBytes ?? 0);
        const promptAllow = route.record.promptOverheadTokens === null ? RESERVED_PROMPT_OVERHEAD_TOKENS : BigInt(route.record.promptOverheadTokens);
        const tBilled = this.billedFor(targetProto);
        const holdRate = holdRateOf(route);
        const ownCost = priceTokens(tBound + extra + this.admitted.appendReserve, reserveRequestInput(holdRate, tBilled, route.record.cacheTtlAsRequested));
        const hiddenCost = priceTokens(promptAllow, reserveInput(holdRate));
        if (ownCost === undefined || hiddenCost === undefined || this.admitted.inputCost === undefined || ownCost + hiddenCost > this.admitted.inputCost) {
          return { ok: false, skipLabel: "price_above_bound" };
        }
      }
    }

    if (this.activePrepared === null) {
      const bytes = mat.translation.upstreamBytes();
      const body: ClientBody = { bytes, value: mat.translation.body, duplicateKeys: false };
      let layout: BodyLayout | null = null;
      try {
        layout = locateMembers(bytes);
      } catch (error) {
        if (error instanceof BodyScanTrapError) throw error;
        // serde_json's output always locates; fallback sends raw bytes.
      }
      this.activePrepared = {
        protocol: mat.translation.upstream,
        value: mat.translation.body,
        body,
        layout,
        overlay: new Overlay(),
        contract: run.deps.gate.contract({ request: mat.translation.contract, body: mat.translation.body }),
        stores: run.lane?.continuation !== undefined && this.client === "open_ai_responses" ? storesContinuation(this.client, this.parsed.value) : false,
        removals: [],
      };
    }

    const local = attemptOverlay(this.activePrepared.protocol, o.canonical.stream, this.activePrepared.value, this.activePrepared.overlay, "");
    if (typeof local === "string") return { ok: false, skipLabel: "translation_refused" };

    return {
      ok: true,
      state: {
        prepared: this.activePrepared,
        translation: mat.translation,
        translationCap: this.activeCap,
      },
    };
  }

  /** Returns the currently cached `PreparedAttemptState` for `protocol`, if already prepared. */
  stateFor(protocol: Protocol): PreparedAttemptState | null {
    if (protocol === this.client) {
      return this.nativePrepared === null ? null : { prepared: this.nativePrepared, translation: null, translationCap: null };
    }
    if (this.activeProto === protocol && this.activeTranslation !== null && this.activePrepared !== null) {
      return { prepared: this.activePrepared, translation: this.activeTranslation, translationCap: this.activeCap };
    }
    return null;
  }

  /** Syncs `run.facts.translation`, `translationCap`, `opencodeTurn`, and `toolIds` to the active attempt's protocol. */
  activateForAttempt(run: RunCore, state: PreparedAttemptState): void {
    run.facts.translation = state.translation;
    run.facts.translationCap = state.translationCap;
    if (state.translation !== null) {
      run.facts.opencodeTurn = false;
      run.facts.turnThinking = null;
    }
    if (run.facts.toolIds !== null && this.lastToolIdsProto !== state.prepared.protocol) {
      run.facts.toolIds.prepare({
        protocol: state.prepared.protocol,
        body: state.prepared.body,
        layout: state.prepared.layout,
        translated: state.translation !== null,
      });
      this.lastToolIdsProto = state.prepared.protocol;
    }
  }

  /** Evicts the active translated body (`releaseRequest()`), preserving any already-committed `keep` translation. */
  releaseActive(keep?: Translation | null): void {
    if (this.activeTranslation !== null && this.activeTranslation !== keep) {
      this.activeTranslation.releaseRequest();
    }
    this.activeProto = null;
    this.activeTranslation = null;
    this.activeCap = null;
    this.activeUnits = null;
    this.activePrepared = null;
    this.activeTrustVerdict = null;
  }

  /** Releases all request-side bodies held by the pool (called at commit / `releaseRequestBody` and `beginModel`). */
  releaseAll(keep?: Translation | null): void {
    this.releaseActive(keep);
    this.nativePrepared = null;
    this.lastToolIdsProto = null;
  }
}
