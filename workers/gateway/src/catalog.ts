import { thinkingSent } from "@gray/control/opencode-thinking";
import { SAMPLING_PARAMETERS, takesSampling } from "@gray/snapshot";
import { rustTrim } from "@gray/errors";
import { compareUtf8 } from "@gray/json";
import { type CustomerRate, defaultMaxOutput } from "@gray/holds";
import { billingUnit, endpointPath, geminiModelValue as geminiModel, isGeneration, modality, PROTOCOLS, SERVICE_TIER_NAMES, type Protocol } from "@gray/protocol";
import { isNitroRouteTier } from "@gray/routing";
import { CONFIDENTIAL_APIS, confidentialView } from "./confidential.ts";
import type { LaneFidesUpstreams } from "./lane/types.ts";
import { pricedQuoteOf, routingGenerationPriceOf, windowCustomerRatesOf } from "./money.ts";
import { CONFIDENTIAL_SUFFIX } from "./preference.ts";
import { jaroWinkler } from "./similarity.ts";
import { listsRoute, routeTierOf } from "@gray/snapshot";
import { type GatewaySnapshot, type ModelInfo, takesTraffic } from "./snapshot.ts";
import { entryRulesOver, NO_TRANSLATION, type TranslationRules } from "./translate.ts";

/**
 * The model catalog the model API publishes (crates/gray-gateway/src/model_catalog.rs): which models a
 * key may call through which APIs, at what price, with what the routes proved and what the metadata
 * says, worked out from the key and route snapshot the gateway already holds (its routes, their
 * quotes and proofs, the translation policy and the model facts ConfigDO puts in it). A listing calls
 * nothing: no route, account or database is asked.
 *
 * A listed model has a live route with a customer price, live being a route that may get traffic (@gray/snapshot
 * `routeTakesTraffic`: unexpired and not past its traffic limit), as routing reads it. A listing is not a promise that a
 * later request passes capacity, budget or capability checks.
 */

/** What Gray knows of a model besides its routes (@gray/snapshot `ModelFacts`); every field optional here. */
export interface Facts {
  readonly name?: string | null;
  readonly created?: number | null;
  readonly context_length?: number | null;
  readonly max_output_tokens?: number | null;
  readonly input_modalities?: readonly string[];
  readonly output_modalities?: readonly string[];
  /** The sampling controls the model takes (@gray/snapshot `samplingOf`); absent: not known, every one is listed. */
  readonly sampling?: readonly string[];
  /**
   * The reasoning effort levels the model supports (@gray/snapshot `reasoningLevelsOf`), in ascending order;
   * absent when the model does not support effort-based reasoning.
   */
  readonly reasoning_levels?: readonly string[];
}

/** One aggregated UTC time-of-day window schedule across a model's live routes (all-in buyer rates). */
export interface ListedTimeWindow {
  readonly utcDays: readonly number[];
  readonly utcStartMinute: number;
  readonly utcEndMinute: number;
  readonly rates: CustomerRate[];
}

/** What the live routes of one listed model offer (model_catalog.rs `Listed`). */
export interface Listed {
  /** A route of the listing's protocol serves it natively (only meaningful for a protocol's listing). */
  native: boolean;
  /** The protocols its live, priced routes speak. */
  readonly protocols: Set<Protocol>;
  /** Each route's customer rate (standard routes when standard supply exists, else all live routes). */
  rates: CustomerRate[];
  /** Optional accelerated service-tier all-in buyer rates (`fast`, `priority`) across live routes. */
  serviceTiers?: Map<string, CustomerRate[]>;
  /** Optional UTC time-of-day schedules collected from routes declaring `timeWindows` (all-in buyer rates). */
  timeWindows?: Map<string, ListedTimeWindow>;
  /** The largest output allowance one of its routes declared (`inference::output_overhead`). */
  outputOverhead: number;
  /** The smallest output cap one of its routes declared (`RouteRecord.maxOutputTokens`); unset when none did. */
  routeOutputCap?: number;
  /** What the routes' probe reports proved (`catalog::capability_words`). */
  readonly capabilities: Set<string>;
  /** A route proved streaming. */
  streams: boolean;
  /** The best `agentTier` a single one of its routes reaches. */
  agentTier: number;
  /**
   * The best `agentTier` a single route of each protocol reaches, by the route's own protocol: what `/v1/models` says of
   * each native generation API (`endpoints[].agent_tier`). Gray admits a request only on one route that proved all it
   * uses (resolution.ts, the combination check), so a client that streams with tools and asks for reasoning reads 3
   * here; `capabilities` and `supported_parameters` pool every route and cannot say it.
   */
  readonly protocolTiers: Map<Protocol, number>;
  /**
   * What a route's current report withdrew after confirming a failed check, which its next check, minutes later,
   * may give back (catalog.rs `recovering_capabilities`), as the snapshot's rebuild found it in force. Pooled like
   * `capabilities`; only configs a client keeps read it (the console's setup): listing, the model list and admission
   * read only what was proved.
   */
  readonly recovering: Set<string>;
  /**
   * Brief 10 T2.3: the clients its restricted routes serve (their relays' `acceptedClients`), and whether a route serves
   * every client. A model none of whose routes is unrestricted is client-only in /v1/models. Absent: unrestricted.
   */
  clients?: Set<string>;
  unrestricted?: boolean;
  /**
   * A route of the listing's protocol (of any, for a listing of every protocol) that proved streaming and tools
   * served a request shaped like OpenCode's own agent turn, by its latest result of the coding-agent check or of
   * customers' requests of that shape, for the thinking OpenCode sends the model now (`servesOpencode`).
   */
  codingAgent: boolean;
}

/**
 * model_catalog.rs `serves_opencode`: whether a model's routes serve OpenCode's agent turn as OpenCode sends it
 * now: one of `passes`, the protocol of a route whose coding-agent result passed and the thinking that result's
 * request carried, has the thinking OpenCode asks the model `id` for on that protocol, `reasoning` being whether
 * the routes OpenCode is configured from proved reasoning (@gray/control `thinkingSent`). A pass with thinking
 * turned off, found while the routes had not proved reasoning, would otherwise make the model OpenCode's default
 * once they proved it, when OpenCode asks a Claude 5.5 model for adaptive thinking with its binding beta. A pass
 * with adaptive thinking counts only where the routes proved reasoning: Gray sends a request with thinking only to a
 * route that proved it (routes.ts `capable`), and OpenCode asks a model that refuses thinking turned off for adaptive
 * thinking without it too.
 */
export function servesOpencode(passes: readonly (readonly [Protocol, string])[], id: string, reasoning: boolean): boolean {
  return passes.some(([protocol, thinking]) => thinking === thinkingSent(protocol, id, reasoning) && (reasoning || thinking !== "adaptive"));
}

/** `agent_tier`: 3 streaming, tools and reasoning; 2 streaming and tools; 1 streaming; else 0. */
export function agentTier(streaming: boolean, tools: boolean, reasoning: boolean): number {
  if (!streaming) return 0;
  if (!tools) return 1;
  return reasoning ? 3 : 2;
}

/**
 * The output cap a listing publishes for a model (`top_provider.max_completion_tokens`, the setups' `limit.output`): the
 * one a request that states no limit is sent with (@gray/holds `defaultMaxOutput`), from the model's maximum (`info`,
 * else its facts') and its routes' smallest declared cap (`routeOutputCap`). Null when nothing states one.
 */
export function publishedMaxOutput(facts: Facts, info: ModelInfo | undefined, routeOutputCap: number | undefined): number | null {
  const big = (n: number | null | undefined) => (typeof n === "number" && Number.isSafeInteger(n) && n > 0 ? BigInt(n) : undefined);
  const cap = defaultMaxOutput({ maxOutput: big(info?.maxOutput) ?? big(facts.max_output_tokens), routeOutputCap: big(routeOutputCap) });
  return cap === undefined ? null : Number(cap);
}

/** A `BTreeSet<Protocol>`'s order: the enum's (@gray/protocol `PROTOCOLS`). */
export function sortProtocols(protocols: Iterable<Protocol>): Protocol[] {
  return [...new Set(protocols)].sort((a, b) => PROTOCOLS.indexOf(a) - PROTOCOLS.indexOf(b));
}

/**
 * `listed_in`: the models a key of `scope` may call through `protocol` (through any API for null), by id
 * in byte order; every model when `scope` is null or empty. A model is listed under a protocol when one
 * of its live, priced routes speaks it (live: `takesTraffic`), or, when no live route of that protocol exists for it at all, when
 * the translation rules (the operator's policy; the confidential entry's own rule, translate.ts `entryRules`) serve it
 * to that protocol's clients from a route's protocol. A native route always wins on generation, its failures included,
 * so such a model is never listed as served otherwise.
 */
export function listedIn(snapshot: GatewaySnapshot, policy: TranslationRules, scope: readonly string[] | null, protocol: Protocol | null, nowMs: number, feeBps: number): Map<string, Listed> {
  // Live: the routes that may get traffic (snapshot.ts `takesTraffic`, the rule routing reads). One past its traffic
  // limit is passed over by every request (`releaseOutdated`), so it lists nothing and prices nothing. A route whose
  // relay declines every request for its model (`decliningSinceMs`, @gray/snapshot declining.ts) is listed by none:
  // the listing alone reads it, and routing still tries it.
  const live = snapshot.routes.filter((r) => takesTraffic(r, nowMs) && listsRoute(r));
  const routed = new Set(protocol === null ? [] : live.filter((r) => r.protocol === protocol).map((r) => r.model));
  const models = new Map<string, Listed>();
  // Each model's coding-agent passes (`servesOpencode`), read once the routes' proofs are pooled.
  const passes = new Map<string, [Protocol, string][]>();
  // Standard untiered route rates per model: base model `pricing` reflects standard routes when present.
  const standardRates = new Map<string, CustomerRate[]>();
  const addTierRate = (entry: Listed, tierName: string, rate: CustomerRate) => {
    entry.serviceTiers ??= new Map();
    const list = entry.serviceTiers.get(tierName);
    if (list === undefined) entry.serviceTiers.set(tierName, [rate]);
    else list.push(rate);
  };
  for (const r of live) {
    const model = r.model;
    // `customer_rate`: the route's approved quote with the platform fee, resolved at `nowMs`, its unit price the `*` one.
    const priced = pricedQuoteOf(r.quote, feeBps, [], nowMs);
    if (priced === undefined) continue;
    if (scope !== null && scope.length > 0 && !scope.includes(model)) continue;
    const native = protocol === null || r.protocol === protocol;
    const translated = protocol !== null && !routed.has(model) && (policy.upstreams(model, protocol)?.includes(r.protocol) ?? false);
    if (!native && !translated) continue;
    let entry = models.get(model);
    if (entry === undefined) {
      entry = { native: false, protocols: new Set(), rates: [], outputOverhead: 0, capabilities: new Set(), streams: false, agentTier: 0, protocolTiers: new Map(), recovering: new Set(), codingAgent: false, clients: new Set(), unrestricted: false };
      models.set(model, entry);
    }
    if (r.acceptedClients !== undefined && r.acceptedClients.length > 0) for (const c of r.acceptedClients) entry.clients!.add(c);
    else entry.unrestricted = true;
    entry.native ||= native;
    entry.streams ||= r.capabilities.streaming;
    const tier = agentTier(r.capabilities.streaming, r.capabilities.tools, r.capabilities.reasoning);
    entry.agentTier = Math.max(entry.agentTier, tier);
    entry.protocolTiers.set(r.protocol, Math.max(entry.protocolTiers.get(r.protocol) ?? 0, tier));
    entry.protocols.add(r.protocol);
    entry.rates.push(priced.rate);
    const routeTier = routeTierOf(r);
    if (routeTier === null) {
      const list = standardRates.get(model);
      if (list === undefined) standardRates.set(model, [priced.rate]);
      else list.push(priced.rate);
    } else if (isNitroRouteTier(routeTier)) {
      addTierRate(entry, routeTier, priced.rate);
      // `service_tier: "priority"` routes to dedicated `tier: "fast"` endpoints as well as `tier: "priority"` (not `lane_relay`).
      if (routeTier === "fast" && r.auth !== "lane_relay") addTierRate(entry, "priority", priced.rate);
    }
    for (const tierName of SERVICE_TIER_NAMES) {
      const tierPriced = routingGenerationPriceOf(r.quote, feeBps, tierName, false, nowMs);
      if (tierPriced !== undefined) addTierRate(entry, tierName, tierPriced.rate);
    }
    const windowRates = windowCustomerRatesOf(r.quote, feeBps);
    if (windowRates.length > 0) {
      entry.timeWindows ??= new Map();
      for (const w of windowRates) {
        const key = `${w.utcDays.join(",")}:${w.utcStartMinute}:${w.utcEndMinute}`;
        let group = entry.timeWindows.get(key);
        if (group === undefined) {
          group = { utcDays: [...w.utcDays], utcStartMinute: w.utcStartMinute, utcEndMinute: w.utcEndMinute, rates: [] };
          entry.timeWindows.set(key, group);
        }
        group.rates.push(w.rate);
      }
    }
    entry.outputOverhead = Math.max(entry.outputOverhead, r.outputOverheadTokens ?? 0);
    if (r.maxOutputTokens !== undefined && (entry.routeOutputCap === undefined || r.maxOutputTokens < entry.routeOutputCap)) entry.routeOutputCap = r.maxOutputTokens;
    for (const word of r.proved ?? []) entry.capabilities.add(word);
    // As the rebuild found them (@gray/snapshot `routeRecovering`), until the next one: the server's catalog judges
    // them at each refresh, not at each read (catalog.rs `projection`, run by inference.rs `refresh_catalog`).
    for (const word of r.recovering ?? []) entry.recovering.add(word);
    // Each thinking's pass of a route that proved streaming and tools: OpenCode's default takes the one of the
    // thinking OpenCode sends the model now. The snapshot carries passes of the route's binding now only
    // (model_catalog.rs `proves_opencode`).
    if (native && r.capabilities.streaming && r.capabilities.tools) {
      for (const thinking of r.codingAgent ?? []) {
        const list = passes.get(model);
        if (list === undefined) passes.set(model, [[r.protocol, thinking]]);
        else list.push([r.protocol, thinking]);
      }
    }
  }
  for (const [model, entry] of models) {
    const std = standardRates.get(model);
    if (std !== undefined && std.length > 0) entry.rates = std;
    entry.codingAgent = servesOpencode(passes.get(model) ?? [], model, entry.capabilities.has("reasoning"));
  }
  return new Map([...models].sort(([a], [b]) => compareUtf8(a, b)));
}

/** What confidential model listing reads of the entry's `fides-cvm/v1` registry. */
export type ConfidentialFides = Pick<LaneFidesUpstreams, "isFidesRoute"> & Partial<Pick<LaneFidesUpstreams, "prepareFides">>;

/** One confidential (`x:confidential`) model entry derived strictly from live attested fides routes. */
export interface ConfidentialListed {
  /** Plain model id (`x`) whose facts and limits apply to `x:confidential`. */
  readonly baseId: string;
  /** The confidential routes' own listing: price, capabilities, caps, and client restrictions alone. */
  readonly listed: Listed;
  /** The confidential APIs (`CONFIDENTIAL_APIS`) clients can call `x:confidential` through. */
  readonly apis: readonly Protocol[];
}

/** One entry ready to render as an OpenAI `/v1/models` object (`openaiModelValue`). */
export interface OpenaiModelEntry {
  readonly id: string;
  /** Snapshot model id whose `facts` and `models` limits apply (`id` for ordinary models, `x` for `x:confidential`). */
  readonly factsId: string;
  readonly listed: Listed;
  readonly apis: readonly Protocol[];
}

function hasLiteralModel(snapshot: GatewaySnapshot, id: string): boolean {
  return snapshot.routes.some((r) => r.model === id) || snapshot.mapped?.some((m) => m.model === id) === true;
}

/**
 * Confidential (`x:confidential`) model entries live in `snapshot` for a key of `scope`, derived strictly from
 * `confidentialView(snapshot, fides)` on `CONFIDENTIAL_APIS` (Chat, Responses, Messages).
 *
 * Pricing, capabilities, output caps, and client restrictions come strictly from live, verified confidential routes
 * alone (never diluted by ordinary routes for `x`). A model already ending in `:confidential`, or whose derived
 * `x:confidential` id already exists as a literal model in `snapshot.routes` or `snapshot.mapped` (matching
 * `stripConfidential`), is never duplicated.
 */
export function confidentialListedIn(
  snapshot: GatewaySnapshot,
  scope: readonly string[] | null,
  nowMs: number,
  feeBps: number,
  fides: ConfidentialFides | undefined,
): Map<string, ConfidentialListed> {
  if (fides === undefined) return new Map();
  const view = confidentialView(snapshot, fides);
  const liveRoutes = view.routes.filter(
    (r) =>
      r.reservedFor === undefined &&
      CONFIDENTIAL_APIS.includes(r.protocol) &&
      r.modelCheckHeld !== true &&
      takesTraffic(r, nowMs) &&
      listsRoute(r) &&
      (fides.prepareFides === undefined || fides.prepareFides(r.endpointId, r.upstreamModel).ok) &&
      pricedQuoteOf(r.quote, feeBps, [], nowMs) !== undefined,
  );
  if (liveRoutes.length === 0) return new Map();
  const scopedView: GatewaySnapshot = { ...view, routes: liveRoutes };
  const baseListed = listedIn(scopedView, NO_TRANSLATION, scope, null, nowMs, feeBps);
  if (baseListed.size === 0) return new Map();
  const confPolicy = entryRulesOver(
    liveRoutes.map((r) => ({ model: r.model, protocol: r.protocol, endpoint: true })),
    view.entryTranslation === "off",
  );
  const out = new Map<string, ConfidentialListed>();
  for (const [baseId, listed] of baseListed) {
    if (baseId.endsWith(CONFIDENTIAL_SUFFIX)) continue;
    const confidentialId = `${baseId}${CONFIDENTIAL_SUFFIX}`;
    if (hasLiteralModel(snapshot, confidentialId)) continue;
    const apis = reachable(confPolicy, baseId, listed.protocols).filter((p) => CONFIDENTIAL_APIS.includes(p));
    if (apis.length === 0) continue;
    out.set(confidentialId, { baseId, listed, apis });
  }
  return new Map([...out].sort(([a], [b]) => compareUtf8(a, b)));
}

/**
 * Every model `/v1/models` and `/v1/models/{id}` publish for `scope`, in UTF-8 byte order:
 * ordinary listed models plus, at the confidential entry (`confidential` set), live `x:confidential` entries.
 */
export function openaiCatalogEntries(
  snapshot: GatewaySnapshot,
  policy: TranslationRules,
  scope: readonly string[] | null,
  nowMs: number,
  feeBps: number,
  confidential?: { readonly fides: ConfidentialFides },
): Map<string, OpenaiModelEntry> {
  const ordinary = listedIn(snapshot, policy, scope, null, nowMs, feeBps);
  const entries = new Map<string, OpenaiModelEntry>();
  for (const [id, listed] of ordinary) {
    entries.set(id, { id, factsId: id, listed, apis: reachable(policy, id, listed.protocols) });
  }
  if (confidential !== undefined) {
    for (const [id, conf] of confidentialListedIn(snapshot, scope, nowMs, feeBps, confidential.fides)) {
      if (entries.has(id)) continue;
      entries.set(id, { id, factsId: conf.baseId, listed: conf.listed, apis: conf.apis });
    }
  }
  return new Map([...entries].sort(([a], [b]) => compareUtf8(a, b)));
}

const GENERATION: readonly Protocol[] = ["open_ai_chat", "open_ai_responses", "anthropic_messages", "gemini"];

/**
 * `reachable`: the APIs a client can call `model` through, given the protocols its routes speak: the
 * generation APIs among them and those the translation policy serves from one of them; then its other APIs, in enum
 * order.
 */
export function reachable(policy: TranslationRules, model: string, served: ReadonlySet<Protocol>): Protocol[] {
  const apis = GENERATION.filter((p) => served.has(p) || (policy.upstreams(model, p)?.some((u) => served.has(u)) ?? false));
  return [...apis, ...sortProtocols(served).filter((p) => !isGeneration(p))];
}

const MILLION = 1_000_000n;
const TRILLION = 1_000_000_000_000n;

/** `per_token`: micro-USD per million as USD per token (OpenRouter's convention), an exact decimal string. */
export function perToken(microusdPerMillion: bigint): string {
  const whole = microusdPerMillion / TRILLION;
  const fraction = microusdPerMillion % TRILLION;
  if (fraction === 0n) return whole.toString();
  return `${whole}.${fraction.toString().padStart(12, "0").replace(/0+$/, "")}`;
}

/** `per_million`: micro-USD per million as USD per million tokens, an exact decimal string. */
export function perMillion(microusdPerMillion: bigint): string {
  const whole = microusdPerMillion / MILLION;
  const fraction = microusdPerMillion % MILLION;
  if (fraction === 0n) return whole.toString();
  return `${whole}.${fraction.toString().padStart(6, "0").replace(/0+$/, "")}`;
}

/** The cheapest rate of each priced component across a model's routes (`Prices`). */
export interface Prices {
  readonly input?: bigint;
  readonly output?: bigint;
  readonly cacheRead?: bigint;
  readonly cacheWrite?: bigint;
  readonly imageInput?: bigint;
  readonly imageOutput?: bigint;
  readonly audioInput?: bigint;
  readonly audioOutput?: bigint;
  /** Price per billing unit, micro-USD per million units. */
  readonly unit?: bigint;
}

function least(values: readonly (bigint | undefined)[]): bigint | undefined {
  let out: bigint | undefined;
  for (const v of values) if (v !== undefined && (out === undefined || v < out)) out = v;
  return out;
}

/**
 * `Prices::of`: each component's cheapest rate among the routes billed by tokens (unset cache prices at
 * the input rate, `CustomerRate::rates`); the unit price's cheapest among every route.
 */
export function pricesOf(rates: readonly CustomerRate[]): Prices {
  const token = rates.filter((r) => r.media.unit === undefined);
  return {
    input: least(token.map((r) => r.input)),
    output: least(token.map((r) => r.output)),
    cacheRead: least(token.map((r) => r.cacheRead ?? r.input)),
    cacheWrite: least(token.map((r) => r.cacheWrite ?? r.input)),
    imageInput: least(token.map((r) => r.media.imageInput)),
    imageOutput: least(token.map((r) => r.media.imageOutput)),
    audioInput: least(token.map((r) => r.media.audioInput)),
    audioOutput: least(token.map((r) => r.media.audioOutput)),
    unit: least(rates.map((r) => r.media.unit)),
  };
}

/**
 * `input_modalities`: the metadata's, else text, with images where a route proved vision. For models
 * served only through text generation APIs, metadata's `"image"` is published only when a live route
 * has proved `vision`; non-generation APIs (such as image edits or videos) keep `"image"` from metadata.
 */
export function inputModalities(facts: Facts, listed: Pick<Listed, "capabilities" | "protocols">): string[] {
  if ((facts.input_modalities ?? []).length > 0) {
    const modalities = [...facts.input_modalities!];
    const generationOnly = listed.protocols.size > 0 && [...listed.protocols].every(isGeneration);
    if (modalities.includes("image") && generationOnly && !listed.capabilities.has("vision")) {
      const filtered = modalities.filter((m) => m !== "image");
      return filtered.length > 0 ? filtered : ["text"];
    }
    return modalities;
  }
  return listed.capabilities.has("vision") ? ["text", "image"] : ["text"];
}

/**
 * `output_modalities`: the metadata's, else what its APIs produce, with images where a route proved image
 * output on a text generation API (a Gemini image model on `generateContent`); sorted, each once.
 */
export function outputModalities(facts: Facts, listed: Pick<Listed, "capabilities" | "protocols">): string[] {
  if ((facts.output_modalities ?? []).length > 0) return [...facts.output_modalities!];
  const words: string[] = sortProtocols(listed.protocols).map(modality);
  if (listed.capabilities.has("image_output")) words.push("image");
  return [...new Set(words)].sort(compareUtf8);
}

/**
 * `supported_parameters`: the OpenRouter parameter names its routes proved: the length control every generation
 * route takes, the sampling controls the model takes (`facts.sampling`, the reference catalog's, which follows each
 * vendor's deprecation: Claude 5.5 takes no temperature), and tools, structured output and reasoning where a probe
 * report verified them; none for a model with no generation API.
 */
export function supportedParameters(listed: Pick<Listed, "capabilities" | "protocols">, facts: Pick<Facts, "sampling" | "reasoning_levels"> = {}): string[] {
  if (![...listed.protocols].some(isGeneration)) return [];
  const out = ["max_tokens", ...SAMPLING_PARAMETERS.filter((p) => takesSampling(facts.sampling, p))];
  const named: readonly (readonly [string, readonly string[]])[] = [
    ["tools", ["tools", "tool_choice"]],
    ["structured_output", ["response_format", "structured_outputs"]],
    ["reasoning", (facts.reasoning_levels?.length ?? 0) > 0 ? ["reasoning", "include_reasoning", "reasoning_effort"] : ["reasoning", "include_reasoning"]],
  ];
  for (const [capability, names] of named) if (listed.capabilities.has(capability)) out.push(...names);
  return out.sort(compareUtf8);
}

/** A JSON value of the listings: objects are written with their keys in byte order, as serde_json's `Map` (a BTreeMap) writes them. */
export type CatalogJson = string | number | boolean | null | readonly CatalogJson[] | { readonly [key: string]: CatalogJson };

/** `openai_model`'s object from its parts: the model, its listing, its facts and the APIs it is reachable through. */
export function openaiModelValue(id: string, listed: Listed, facts: Facts, apis: readonly Protocol[]): { readonly [key: string]: CatalogJson } {
  const prices = pricesOf(listed.rates);
  const pricing: Record<string, CatalogJson> = {};
  const pricingPerMillion: Record<string, CatalogJson> = {};
  const components: readonly (readonly [string, bigint | undefined])[] = [
    ["prompt", prices.input],
    ["completion", prices.output],
    ["input_cache_read", prices.cacheRead],
    ["input_cache_write", prices.cacheWrite],
    ["image", prices.imageInput],
    ["image_output", prices.imageOutput],
    ["audio", prices.audioInput],
    ["audio_output", prices.audioOutput],
  ];
  for (const [key, rate] of components) {
    if (rate !== undefined) {
      pricing[key] = perToken(rate);
      pricingPerMillion[key] = perMillion(rate);
    }
  }
  const unit = sortProtocols(listed.protocols)
    .map(billingUnit)
    .find((u) => u !== undefined);
  if (prices.unit !== undefined && unit !== undefined) {
    // A unit-billed route charges per image, second, character or request; named so a client never
    // reads it as a token price.
    pricing.per_unit = perToken(prices.unit);
    pricing.unit = unit.replace(/s+$/, "");
  }
  let timeWindowsJson: CatalogJson[] | undefined;
  if (listed.timeWindows !== undefined && listed.timeWindows.size > 0) {
    const ordered = [...listed.timeWindows.values()].sort(
      (a, b) => a.utcStartMinute - b.utcStartMinute || a.utcEndMinute - b.utcEndMinute || compareUtf8(a.utcDays.join(","), b.utcDays.join(",")),
    );
    timeWindowsJson = ordered.map((w) => {
      const wp = pricesOf(w.rates);
      const wPricing: Record<string, CatalogJson> = {};
      const wPricingPerMillion: Record<string, CatalogJson> = {};
      const wComponents: readonly (readonly [string, bigint | undefined])[] = [
        ["prompt", wp.input],
        ["completion", wp.output],
        ["input_cache_read", wp.cacheRead],
        ["input_cache_write", wp.cacheWrite],
      ];
      for (const [key, rate] of wComponents) {
        if (rate !== undefined) {
          wPricing[key] = perToken(rate);
          wPricingPerMillion[key] = perMillion(rate);
        }
      }
      return sorted({
        utc_days: [...w.utcDays],
        utc_start_minute: w.utcStartMinute,
        utc_end_minute: w.utcEndMinute,
        pricing: sorted(wPricing),
        pricing_per_million: sorted(wPricingPerMillion),
      });
    });
  }
  let serviceTiersJson: Record<string, CatalogJson> | undefined;
  if (listed.serviceTiers !== undefined && listed.serviceTiers.size > 0) {
    const out: Record<string, CatalogJson> = {};
    for (const tierName of [...listed.serviceTiers.keys()].sort(compareUtf8)) {
      const tp = pricesOf(listed.serviceTiers.get(tierName)!);
      const tPricing: Record<string, CatalogJson> = {};
      const tPricingPerMillion: Record<string, CatalogJson> = {};
      const tComponents: readonly (readonly [string, bigint | undefined])[] = [
        ["prompt", tp.input],
        ["completion", tp.output],
        ["input_cache_read", tp.cacheRead],
        ["input_cache_write", tp.cacheWrite],
      ];
      for (const [key, rate] of tComponents) {
        if (rate !== undefined) {
          tPricing[key] = perToken(rate);
          tPricingPerMillion[key] = perMillion(rate);
        }
      }
      if (Object.keys(tPricing).length > 0) {
        out[tierName] = sorted({ pricing: sorted(tPricing), pricing_per_million: sorted(tPricingPerMillion) });
      }
    }
    if (Object.keys(out).length > 0) serviceTiersJson = sorted(out);
  }
  const name = facts.name ?? id;
  const slash = id.indexOf("/");
  const contextLength = facts.context_length ?? null;
  const created = facts.created ?? 0;
  const createdDate = new Date(created * 1000);
  const createdAt = Number.isNaN(createdDate.getTime()) ? "1970-01-01T00:00:00Z" : createdDate.toISOString().replace(".000Z", "Z");
  return sorted({
    id,
    type: "model",
    object: "model",
    created,
    created_at: createdAt,
    owned_by: slash >= 0 ? id.slice(0, slash) : "gray",
    name,
    // Claude Code's gateway model discovery reads `display_name`.
    display_name: name,
    context_length: contextLength,
    architecture: sorted({ input_modalities: inputModalities(facts, listed), output_modalities: outputModalities(facts, listed) }),
    pricing: sorted(pricing),
    pricing_per_million: sorted(pricingPerMillion),
    ...(serviceTiersJson === undefined ? {} : { service_tiers: serviceTiersJson }),
    ...(timeWindowsJson === undefined ? {} : { time_windows: timeWindowsJson }),
    top_provider: sorted({ context_length: contextLength, max_completion_tokens: facts.max_output_tokens ?? null }),
    supported_parameters: supportedParameters(listed, facts),
    ...([...listed.protocols].some(isGeneration) && listed.capabilities.has("reasoning") && (facts.reasoning_levels?.length ?? 0) > 0
      ? { supported_reasoning_levels: [...facts.reasoning_levels!] }
      : {}),
    // Brief 10 T2.3: served to named clients only (every route's relay restricts it): which clients, never why.
    ...(listed.unrestricted === false && listed.clients !== undefined && listed.clients.size > 0
      ? { client_only: true, supported_clients: [...listed.clients].sort(compareUtf8) }
      : {}),
    // A native generation API also says the best one route of it proved (`agent_tier`, `Listed.protocolTiers`). A translated
    // one says nothing: its requests are admitted on another protocol's routes.
    endpoints: apis.map((p) =>
      listed.protocols.has(p)
        ? sorted({ protocol: p, path: endpointPath(p, id, false), ...(GENERATION.includes(p) ? { agent_tier: listed.protocolTiers.get(p) ?? 0 } : {}) })
        : sorted({ protocol: p, path: endpointPath(p, id, false), translated: true }),
    ),
  });
}

/**
 * `gemini_model_value`: @gray/protocol's `geminiModelValue`, the one the `gemini-gateway` replay checks, its keys in
 * serde_json's order. No `countTokens` while this gateway does not count tokens (declared, conformance/README.md).
 */
export function geminiModelValue(id: string, native: boolean): { readonly [key: string]: CatalogJson } {
  const model = geminiModel(id, native);
  return { displayName: model.displayName, name: model.name, supportedGenerationMethods: [...model.supportedGenerationMethods] };
}

function sorted(o: Record<string, CatalogJson>): { readonly [key: string]: CatalogJson } {
  const out: Record<string, CatalogJson> = {};
  for (const key of Object.keys(o).sort(compareUtf8)) out[key] = o[key]!;
  return out;
}

/** How similar a suggestion must be (model_resolution.rs `SUGGESTION_SIMILARITY`). */
const SUGGESTION_SIMILARITY = 0.8;

function tail(id: string): string {
  const at = id.lastIndexOf("/");
  return at >= 0 ? id.slice(at + 1) : id;
}

/**
 * `model_resolution::suggest`: up to three of `known` most like `model`, best first (ties by id): compared
 * as a whole and without the vendor prefix, in lower case, by Jaro-Winkler similarity of at least 0.8.
 */
export function suggest(model: string, known: Iterable<string>): string[] {
  const wanted = rustTrim(model).toLowerCase();
  const wantedTail = tail(wanted);
  const scored: [number, string][] = [];
  for (const id of known) {
    const lower = id.toLowerCase();
    const score = Math.max(jaroWinkler(wanted, lower), jaroWinkler(wantedTail, tail(lower)));
    if (score >= SUGGESTION_SIMILARITY) scored.push([score, id]);
  }
  scored.sort((a, b) => b[0] - a[0] || compareUtf8(a[1], b[1]));
  return scored.slice(0, 3).map(([, id]) => id);
}
