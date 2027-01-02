import { asArray, asStr, asU64, get, isObject, JsonError, jsonEqual, parseSerde, toJsonString, type Json, type JsonObject, type SerdeValue } from "@gray/json";
import { isLabel, utf8Length } from "./label.ts";

/**
 * A completion's usage evidence as crates/gray-ledger/src/supply.rs reads, stores and checks it:
 * `FinalizationEvidence` (its serde reading and writing), `FinalizationEvidence::validate`,
 * `usage_cost`, `safe_usage_counters` and `generation_token_counters`, and what
 * `UsageAccrual::new` takes from them: the supplier, the payable and the tokens of the accrual.
 * The projection (workers/jobs/src/projection.ts) runs `checkEvidence` on the evidence a shard's
 * settlement carries, so PostgreSQL never records a payable, a supplier or a token count its
 * evidence does not support. Held to the Rust code by the conformance area `evidence`.
 *
 * Integers are `bigint` (u64 and u128 arithmetic, as Rust does it); JSON is read with
 * @gray/json (serde_json's numbers). One reading serde allows is not ported: a struct written as a
 * JSON array of its fields. The projection refuses any evidence text that is not exactly what the
 * ledger stores (`storedEvidence`), and an array never is.
 */

const U64_MAX = 0xffff_ffff_ffff_ffffn;
const U32_MAX = 0xffff_ffffn;
const I64_MAX = 0x7fff_ffff_ffff_ffffn;
const U128_MAX = (1n << 128n) - 1n;

/** The largest evidence the ledger takes, in bytes of its stored JSON (`validate`). */
export const MAX_EVIDENCE_BYTES = 16384;
/** supply.rs MAX_PLATFORM_FEE_BPS. */
export const MAX_PLATFORM_FEE_BPS = 10_000n;
/** supply.rs BILLING_UNITS: non-token units, each also the raw usage key holding its count. */
export const BILLING_UNITS = ["images", "videos", "seconds", "characters", "requests"] as const;
/** supply.rs GEMINI_MODALITIES. */
export const GEMINI_MODALITIES = ["TEXT", "IMAGE", "AUDIO", "VIDEO", "DOCUMENT"] as const;
/** Accelerated service tiers that may appear in evidence when non-standard pricing applied. */
export const EVIDENCE_SERVICE_TIERS = ["fast", "priority", "turbo"] as const;
export type EvidenceServiceTier = (typeof EVIDENCE_SERVICE_TIERS)[number];
/** Per-call billable hosted tool names that may appear in evidence usage and prices. */
export const EVIDENCE_HOSTED_TOOLS = ["web_search", "google_search", "code_execution", "file_search"] as const;
export type EvidenceHostedTool = (typeof EVIDENCE_HOSTED_TOOLS)[number];
/** Default hold/billing ceiling for unbounded hosted tools (matches `@gray/protocol` `DEFAULT_UNBOUNDED_TOOL_USES`). */
export const DEFAULT_UNBOUNDED_TOOL_USES = 20n;
export type HostedToolCounts = Readonly<Partial<Record<EvidenceHostedTool, bigint>>>;
export type HostedToolPrices = Readonly<Partial<Record<EvidenceHostedTool, bigint>>>;
/** Effective per-tool `max_uses` limits from the client request (`null` = unbounded default 20). */
export type HostedToolMaxUses = Readonly<Partial<Record<EvidenceHostedTool, bigint | null>>>;
/** Composite input-media billing units on `open_ai_videos` (all kinds) and `open_ai_image_edits` (`input_images` only). */
export const EVIDENCE_INPUT_MEDIA_KINDS = ["input_images", "input_video_seconds", "input_audio_seconds"] as const;
export type EvidenceInputMediaKind = (typeof EVIDENCE_INPUT_MEDIA_KINDS)[number];
const IMAGE_EDIT_INPUT_MEDIA_KINDS: readonly EvidenceInputMediaKind[] = ["input_images"];
export type InputMediaCounts = Readonly<Partial<Record<EvidenceInputMediaKind, bigint>>>;
export type InputMediaPrices = Readonly<Partial<Record<EvidenceInputMediaKind, bigint>>>;

/** Why the ledger refuses: its Error::Transition, Error::Amount or Error::Conflict. */
export type RefusalKind = "transition" | "amount" | "conflict";

/** A refusal of the ledger, as `generationTokenCounters` returns one. */
export class Refusal {
  readonly kind: RefusalKind;
  constructor(kind: RefusalKind) {
    this.kind = kind;
  }
}
const refuse = (kind: RefusalKind): never => {
  throw new Refusal(kind);
};

/** UsageCounters, serde names. */
export interface UsageCounters {
  readonly input_tokens: bigint;
  readonly output_tokens: bigint;
  readonly cache_read_input_tokens: bigint;
  readonly cache_write_input_tokens: bigint;
  readonly cache_write_1h_input_tokens: bigint;
  readonly image_input_tokens: bigint;
  readonly audio_input_tokens: bigint;
  readonly image_output_tokens: bigint;
  readonly audio_output_tokens: bigint;
  readonly units: bigint;
  /** Per-call billable hosted tool invocations; absent when none occurred. */
  readonly tool_calls?: HostedToolCounts;
  /** Composite input-media units billed on `open_ai_videos`; absent when none occurred. */
  readonly input_media?: InputMediaCounts;
}

/** The counters after the two required ones, in declaration order (all `#[serde(default, skip_serializing_if = "is_zero")]`). */
const OPTIONAL_COUNTERS = [
  "cache_read_input_tokens",
  "cache_write_input_tokens",
  "cache_write_1h_input_tokens",
  "image_input_tokens",
  "audio_input_tokens",
  "image_output_tokens",
  "audio_output_tokens",
  "units",
] as const;

const ZERO: UsageCounters = {
  input_tokens: 0n,
  output_tokens: 0n,
  cache_read_input_tokens: 0n,
  cache_write_input_tokens: 0n,
  cache_write_1h_input_tokens: 0n,
  image_input_tokens: 0n,
  audio_input_tokens: 0n,
  image_output_tokens: 0n,
  audio_output_tokens: 0n,
  units: 0n,
};

const COUNTERS = ["input_tokens", "output_tokens", ...OPTIONAL_COUNTERS] as const;

function sameCounters(a: UsageCounters, b: UsageCounters): boolean {
  return COUNTERS.every((k) => a[k] === b[k]);
}

/**
 * An answer billed at the request's output cap (R2-P0-01, OUTPUT_OVERRUN charge_limit), as the hosted-tool cap is
 * stated: the upstream reported more output than the cap, the billed output is exactly the cap, and every other
 * counter is the reported one. Nothing else lets the billed usage differ from the reported.
 */
function cappedAtOutput(native: UsageCounters, billed: UsageCounters, cap: bigint | undefined): boolean {
  if (cap === undefined || native.output_tokens <= cap || billed.output_tokens !== cap) return false;
  return COUNTERS.every((k) => k === "output_tokens" || native[k] === billed[k]);
}

/** `counts_tokens`: any token counter is set (units are not tokens). */
export function countsTokens(u: UsageCounters): boolean {
  return COUNTERS.some((k) => k !== "units" && u[k] !== 0n);
}

/** MediaRates (`#[serde(deny_unknown_fields)]`), serde names; null is unset. */
export interface MediaRates {
  readonly image_input_microusd_per_million: bigint | null;
  readonly audio_input_microusd_per_million: bigint | null;
  readonly image_output_microusd_per_million: bigint | null;
  readonly audio_output_microusd_per_million: bigint | null;
  readonly unit_microusd_per_million: bigint | null;
}
const MEDIA_FIELDS = [
  "image_input_microusd_per_million",
  "audio_input_microusd_per_million",
  "image_output_microusd_per_million",
  "audio_output_microusd_per_million",
  "unit_microusd_per_million",
] as const;
const NO_MEDIA: MediaRates = {
  image_input_microusd_per_million: null,
  audio_input_microusd_per_million: null,
  image_output_microusd_per_million: null,
  audio_output_microusd_per_million: null,
  unit_microusd_per_million: null,
};
const mediaEmpty = (m: MediaRates) => MEDIA_FIELDS.every((k) => m[k] === null);

export interface SupplierQuote {
  readonly offer_id: string;
  readonly offer_version: bigint;
  readonly model: string;
  readonly protocol: string;
  readonly provider_endpoint: string;
  readonly provider_workspace: string;
  readonly input_microusd_per_million: bigint;
  readonly output_microusd_per_million: bigint;
  readonly cache_read_microusd_per_million: bigint | null;
  readonly cache_write_microusd_per_million: bigint | null;
  readonly cache_write_1h_microusd_per_million: bigint | null;
  readonly media: MediaRates;
  /** Per-call supplier prices for billable hosted tools (micro-USD per call); absent when unset. */
  readonly tool_prices?: HostedToolPrices;
  /** Per-unit supplier prices for video input media (micro-USD per image or input second); absent when unset. */
  readonly input_media_prices?: InputMediaPrices;
}

export interface FinalizationEvidence {
  readonly model: string;
  readonly protocol: string;
  readonly price_version: string;
  readonly customer_input_microusd_per_million: bigint;
  readonly customer_output_microusd_per_million: bigint;
  readonly customer_cache_read_microusd_per_million: bigint | null;
  readonly customer_cache_write_microusd_per_million: bigint | null;
  readonly customer_cache_write_1h_microusd_per_million: bigint | null;
  readonly customer_media: MediaRates;
  readonly unit: string | null;
  readonly usage: UsageCounters;
  readonly raw_usage: Json;
  readonly provider_endpoint: string;
  readonly provider_workspace: string;
  readonly quote: SupplierQuote | null;
  readonly platform_fee_bps: bigint | null;
  readonly client_protocol: string | null;
  /** Accelerated service tier billed (`fast` or `priority`); absent/null for standard pricing. */
  readonly service_tier?: EvidenceServiceTier | null;
  /** True when the offer's long-context tier applied to this request; absent/false otherwise. */
  readonly long_context?: boolean;
  /** Per-call customer prices for billable hosted tools (micro-USD per call); absent when unset. */
  readonly customer_tool_prices?: HostedToolPrices;
  /** Effective per-tool `max_uses` limits (`null` = unbounded default 20); absent when unset. */
  readonly tool_call_max_uses?: HostedToolMaxUses;
  /** Per-unit customer prices for video input media (micro-USD per image or input second); absent when unset. */
  readonly customer_input_media_prices?: InputMediaPrices;
  /**
   * The request's output cap (`max_tokens × candidates`) when the answer was billed at it (gateway OUTPUT_OVERRUN
   * charge_limit, R2-P0-01): `raw_usage` keeps what the upstream reported, and `usage.output_tokens` is this cap.
   * Absent otherwise.
   */
  readonly output_cap?: bigint;
  /** Settlement mode; absent on legacy/public evidence (defaults to `"public"`). Non-public modes require an explicit `EvidenceSettlementPolicy`. */
  readonly settlement_mode?: string;
  /** Companion pool identifier; must be absent or null for public evidence. */
  readonly private_pool_id?: string | null;
  /** Companion tariff version; must be absent or null for public evidence. */
  readonly clearing_version?: bigint | null;
}

/** Input passed to an injected `EvidenceSettlementPolicy.validateRow` hook. */
export interface EvidenceSettlementPolicyInput {
  /** The evidence's `protocol`: a policy may give a synthetic protocol its own rule (a pool term's shortfall chunk). */
  readonly protocol: string;
  readonly settlementMode: string | undefined;
  readonly privatePoolId: string | null;
  readonly clearingVersion: bigint | null;
  readonly platformFeeBps: bigint | null;
  readonly hasQuote: boolean;
  readonly amount: bigint;
  readonly payable: bigint | null;
}

/**
 * Optional pluggable settlement-mode validator for `parseEvidence` / `validateEvidence` /
 * `checkEvidence`. When omitted, non-public `settlement_mode` values and companion fields fail
 * closed (`conflict` / parse rejection).
 */
export interface EvidenceSettlementPolicy {
  readonly isKnownMode: (mode: string) => boolean;
  /** Whether the quote-plus-fee rate check is the policy's own (`protocol`: the evidence's). */
  readonly skipsQuoteFeeCheck: (mode: string | undefined, protocol: string) => boolean;
  readonly validateRow: (
    input: EvidenceSettlementPolicyInput,
  ) => { readonly ok: true } | { readonly ok: false; readonly code: "amount" | "conflict" };
}

export interface EvidenceCheckOptions {
  readonly settlementPolicy?: EvidenceSettlementPolicy;
}

// ---------------------------------------------------------------------------------------------
// Reading (serde derive over serde_json): a struct is a JSON object; unknown members are ignored
// except in MediaRates; a missing member is an error unless it is an Option (None) or has
// `#[serde(default)]`; an explicit null is None for an Option and a type error otherwise.
// ---------------------------------------------------------------------------------------------

class NotEvidence extends Error {}
const bad = (why: string): never => {
  throw new NotEvidence(why);
};

function u64(v: Json, what: string): bigint {
  return asU64(v) ?? bad(`${what} is not a u64`);
}
function str(v: Json, what: string): string {
  return asStr(v) ?? bad(`${what} is not a string`);
}
function required(o: JsonObject, key: string): Json {
  const v = get(o, key);
  return v === undefined ? bad(`missing field ${key}`) : v;
}
/** `Option<T>`: missing or null is None. */
function option<T>(o: JsonObject, key: string, read: (v: Json, what: string) => T): T | null {
  const v = get(o, key);
  return v === undefined || v === null ? null : read(v, key);
}
/** A struct: a JSON object. */
function struct(v: Json, what: string): JsonObject {
  return isObject(v) ? v : bad(`${what} is not an object`);
}

function readToolMap(o: JsonObject, key: string): HostedToolCounts | undefined {
  const v = get(o, key);
  if (v === undefined || v === null) return undefined;
  const m = struct(v, key);
  const out: Partial<Record<EvidenceHostedTool, bigint>> = {};
  for (const k of Object.keys(m)) {
    if (!(EVIDENCE_HOSTED_TOOLS as readonly string[]).includes(k)) bad(`unknown field ${k} in ${key}`);
    out[k as EvidenceHostedTool] = u64(m[k]!, `${key}.${k}`);
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function readInputMediaMap(o: JsonObject, key: string): InputMediaCounts | undefined {
  const v = get(o, key);
  if (v === undefined || v === null) return undefined;
  const m = struct(v, key);
  const out: Partial<Record<EvidenceInputMediaKind, bigint>> = {};
  for (const k of Object.keys(m)) {
    if (!(EVIDENCE_INPUT_MEDIA_KINDS as readonly string[]).includes(k)) bad(`unknown field ${k} in ${key}`);
    out[k as EvidenceInputMediaKind] = u64(m[k]!, `${key}.${k}`);
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function readToolMaxUses(o: JsonObject, key: string): HostedToolMaxUses | undefined {
  const v = get(o, key);
  if (v === undefined || v === null) return undefined;
  const m = struct(v, key);
  const out: Partial<Record<EvidenceHostedTool, bigint | null>> = {};
  for (const k of Object.keys(m)) {
    if (!(EVIDENCE_HOSTED_TOOLS as readonly string[]).includes(k)) bad(`unknown field ${k} in ${key}`);
    const val = m[k];
    if (val === null) {
      out[k as EvidenceHostedTool] = null;
    } else {
      const n = u64(val!, `${key}.${k}`);
      if (n === 0n) bad(`${key}.${k} must be at least 1`);
      out[k as EvidenceHostedTool] = n;
    }
  }
  return Object.keys(out).length > 0 ? out : undefined;
}

function readServiceTier(o: JsonObject, key: string): EvidenceServiceTier | null {
  const v = get(o, key);
  if (v === undefined || v === null) return null;
  const s = str(v, key);
  if (!(EVIDENCE_SERVICE_TIERS as readonly string[]).includes(s)) bad(`invalid ${key}`);
  return s as EvidenceServiceTier;
}

function readOptionalBool(o: JsonObject, key: string): boolean {
  const v = get(o, key);
  if (v === undefined || v === null) return false;
  if (typeof v !== "boolean") return bad(`${key} is not a boolean`);
  return v;
}

function readSettlementMode(o: JsonObject, key: string, policy?: EvidenceSettlementPolicy): string | null {
  const v = get(o, key);
  if (v === undefined || v === null) return null;
  const s = str(v, key);
  if (policy !== undefined) {
    if (!policy.isKnownMode(s)) return bad(`invalid ${key}`);
    return s;
  }
  if (s !== "public") return bad(`invalid ${key}`);
  return "public";
}

function readUsage(v: Json): UsageCounters {
  const o = struct(v, "usage");
  const out: Record<string, unknown> = { input_tokens: u64(required(o, "input_tokens"), "input_tokens"), output_tokens: u64(required(o, "output_tokens"), "output_tokens") };
  for (const k of OPTIONAL_COUNTERS) {
    const m = get(o, k);
    out[k] = m === undefined ? 0n : u64(m, k);
  }
  const toolCalls = readToolMap(o, "tool_calls");
  if (toolCalls !== undefined) out.tool_calls = toolCalls;
  const inputMedia = readInputMediaMap(o, "input_media");
  if (inputMedia !== undefined) out.input_media = inputMedia;
  return out as unknown as UsageCounters;
}

/** `#[serde(default)] MediaRates`: missing is empty; it must otherwise be an object of known members. */
function readMedia(o: JsonObject, key: string): MediaRates {
  const v = get(o, key);
  if (v === undefined) return NO_MEDIA;
  const m = struct(v, key);
  for (const k of Object.keys(m)) if (!(MEDIA_FIELDS as readonly string[]).includes(k)) bad(`unknown field ${k} in ${key}`);
  const out: Record<string, bigint | null> = {};
  for (const k of MEDIA_FIELDS) out[k] = option(m, k, u64);
  return out as unknown as MediaRates;
}

function readQuote(v: Json): SupplierQuote {
  const o = struct(v, "quote");
  const toolPrices = readToolMap(o, "tool_prices");
  const inputMediaPrices = readInputMediaMap(o, "input_media_prices");
  return {
    offer_id: str(required(o, "offer_id"), "offer_id"),
    offer_version: u64(required(o, "offer_version"), "offer_version"),
    model: str(required(o, "model"), "model"),
    protocol: str(required(o, "protocol"), "protocol"),
    provider_endpoint: str(required(o, "provider_endpoint"), "provider_endpoint"),
    provider_workspace: str(required(o, "provider_workspace"), "provider_workspace"),
    input_microusd_per_million: u64(required(o, "input_microusd_per_million"), "input_microusd_per_million"),
    output_microusd_per_million: u64(required(o, "output_microusd_per_million"), "output_microusd_per_million"),
    cache_read_microusd_per_million: option(o, "cache_read_microusd_per_million", u64),
    cache_write_microusd_per_million: option(o, "cache_write_microusd_per_million", u64),
    cache_write_1h_microusd_per_million: option(o, "cache_write_1h_microusd_per_million", u64),
    media: readMedia(o, "media"),
    ...(toolPrices === undefined ? {} : { tool_prices: toolPrices }),
    ...(inputMediaPrices === undefined ? {} : { input_media_prices: inputMediaPrices }),
  };
}

/**
 * `serde_json::from_str::<FinalizationEvidence>(text)`, or null where it fails. One divergence: a
 * known member given twice is an error to serde and the last value here (the projection refuses
 * such a text anyway, since it is not the stored form).
 */
export function parseEvidence(text: string, options?: EvidenceCheckOptions): FinalizationEvidence | null {
  try {
    const o = struct(parseSerde(text), "evidence");
    const serviceTier = readServiceTier(o, "service_tier");
    const longContext = readOptionalBool(o, "long_context");
    const customerToolPrices = readToolMap(o, "customer_tool_prices");
    const toolCallMaxUses = readToolMaxUses(o, "tool_call_max_uses");
    const customerInputMediaPrices = readInputMediaMap(o, "customer_input_media_prices");
    const outputCap = option(o, "output_cap", u64) ?? undefined;
    const settlementMode = readSettlementMode(o, "settlement_mode", options?.settlementPolicy);
    const privatePoolId = option(o, "private_pool_id", str);
    const clearingVersion = option(o, "clearing_version", u64);
    return {
      model: str(required(o, "model"), "model"),
      protocol: str(required(o, "protocol"), "protocol"),
      price_version: str(required(o, "price_version"), "price_version"),
      customer_input_microusd_per_million: u64(required(o, "customer_input_microusd_per_million"), "customer_input_microusd_per_million"),
      customer_output_microusd_per_million: u64(required(o, "customer_output_microusd_per_million"), "customer_output_microusd_per_million"),
      customer_cache_read_microusd_per_million: option(o, "customer_cache_read_microusd_per_million", u64),
      customer_cache_write_microusd_per_million: option(o, "customer_cache_write_microusd_per_million", u64),
      customer_cache_write_1h_microusd_per_million: option(o, "customer_cache_write_1h_microusd_per_million", u64),
      customer_media: readMedia(o, "customer_media"),
      unit: option(o, "unit", str),
      usage: readUsage(required(o, "usage")),
      raw_usage: required(o, "raw_usage"),
      provider_endpoint: str(required(o, "provider_endpoint"), "provider_endpoint"),
      provider_workspace: str(required(o, "provider_workspace"), "provider_workspace"),
      quote: option(o, "quote", readQuote),
      platform_fee_bps: option(o, "platform_fee_bps", (v, what) => {
        const n = u64(v, what);
        return n <= U32_MAX ? n : bad(`${what} is not a u32`);
      }),
      client_protocol: option(o, "client_protocol", str),
      ...(serviceTier === null ? {} : { service_tier: serviceTier }),
      ...(longContext ? { long_context: true } : {}),
      ...(customerToolPrices === undefined ? {} : { customer_tool_prices: customerToolPrices }),
      ...(toolCallMaxUses === undefined ? {} : { tool_call_max_uses: toolCallMaxUses }),
      ...(customerInputMediaPrices === undefined ? {} : { customer_input_media_prices: customerInputMediaPrices }),
      ...(outputCap === undefined ? {} : { output_cap: outputCap }),
      ...(settlementMode === null ? {} : { settlement_mode: settlementMode }),
      ...(privatePoolId === null ? {} : { private_pool_id: privatePoolId }),
      ...(clearingVersion === null ? {} : { clearing_version: clearingVersion }),
    };
  } catch (err) {
    if (err instanceof NotEvidence || err instanceof JsonError) return null;
    throw err;
  }
}

// ---------------------------------------------------------------------------------------------
// Writing (serde derive: members in declaration order, the skipped ones left out).
// ---------------------------------------------------------------------------------------------

/** A struct's JSON: members in the order given, undefined ones left out. */
function structJson(members: readonly (readonly [string, string | undefined])[]): string {
  return `{${members
    .filter((m): m is readonly [string, string] => m[1] !== undefined)
    .map(([k, v]) => `${JSON.stringify(k)}:${v}`)
    .join(",")}}`;
}
const opt = (v: SerdeValue | null): string | undefined => (v === null ? undefined : toJsonString(v));

function toolMapJson(m: HostedToolCounts | HostedToolPrices | undefined, skipZero: boolean): string | undefined {
  if (m === undefined) return undefined;
  const members: (readonly [string, string | undefined])[] = [];
  for (const k of EVIDENCE_HOSTED_TOOLS) {
    const v = m[k];
    if (v === undefined || (skipZero && v === 0n)) continue;
    members.push([k, toJsonString(v)]);
  }
  return members.length === 0 ? undefined : structJson(members);
}

function toolMaxUsesJson(m: HostedToolMaxUses | undefined): string | undefined {
  if (m === undefined) return undefined;
  const members: (readonly [string, string | undefined])[] = [];
  for (const k of EVIDENCE_HOSTED_TOOLS) {
    if (!Object.hasOwn(m, k)) continue;
    const v = m[k];
    if (v === undefined) continue;
    members.push([k, v === null ? "null" : toJsonString(v)]);
  }
  return members.length === 0 ? undefined : structJson(members);
}

function inputMediaMapJson(m: InputMediaCounts | InputMediaPrices | undefined, skipZero: boolean): string | undefined {
  if (m === undefined) return undefined;
  const members: (readonly [string, string | undefined])[] = [];
  for (const k of EVIDENCE_INPUT_MEDIA_KINDS) {
    const v = m[k];
    if (v === undefined || (skipZero && v === 0n)) continue;
    members.push([k, toJsonString(v)]);
  }
  return members.length === 0 ? undefined : structJson(members);
}

function usageJson(u: UsageCounters): string {
  return structJson([
    ["input_tokens", toJsonString(u.input_tokens)],
    ["output_tokens", toJsonString(u.output_tokens)],
    ...OPTIONAL_COUNTERS.map((k) => [k, u[k] === 0n ? undefined : toJsonString(u[k])] as const),
    ["tool_calls", toolMapJson(u.tool_calls, true)],
    ["input_media", inputMediaMapJson(u.input_media, true)],
  ]);
}

function mediaJson(m: MediaRates): string | undefined {
  return mediaEmpty(m) ? undefined : structJson(MEDIA_FIELDS.map((k) => [k, opt(m[k])] as const));
}

function quoteJson(q: SupplierQuote): string {
  return structJson([
    ["offer_id", toJsonString(q.offer_id)],
    ["offer_version", toJsonString(q.offer_version)],
    ["model", toJsonString(q.model)],
    ["protocol", toJsonString(q.protocol)],
    ["provider_endpoint", toJsonString(q.provider_endpoint)],
    ["provider_workspace", toJsonString(q.provider_workspace)],
    ["input_microusd_per_million", toJsonString(q.input_microusd_per_million)],
    ["output_microusd_per_million", toJsonString(q.output_microusd_per_million)],
    ["cache_read_microusd_per_million", opt(q.cache_read_microusd_per_million)],
    ["cache_write_microusd_per_million", opt(q.cache_write_microusd_per_million)],
    ["cache_write_1h_microusd_per_million", opt(q.cache_write_1h_microusd_per_million)],
    ["media", mediaJson(q.media)],
    ["tool_prices", toolMapJson(q.tool_prices, false)],
    ["input_media_prices", inputMediaMapJson(q.input_media_prices, false)],
  ]);
}

/** `serde_json::to_string(&evidence)`: the JSON the ledger stores and hashes. */
export function storedEvidence(e: FinalizationEvidence): string {
  // Omit Dark Pool settlement keys for legacy/public evidence with null pool/version so stored JSON
  // and evidence SHA-256 / keccak256 hashes remain 100% byte-identical across rolling upgrades.
  const emitSettlementMode =
    e.settlement_mode !== undefined &&
    (e.settlement_mode !== "public" || e.private_pool_id != null || e.clearing_version != null);
  return structJson([
    ["model", toJsonString(e.model)],
    ["protocol", toJsonString(e.protocol)],
    ["price_version", toJsonString(e.price_version)],
    ["customer_input_microusd_per_million", toJsonString(e.customer_input_microusd_per_million)],
    ["customer_output_microusd_per_million", toJsonString(e.customer_output_microusd_per_million)],
    ["customer_cache_read_microusd_per_million", opt(e.customer_cache_read_microusd_per_million)],
    ["customer_cache_write_microusd_per_million", opt(e.customer_cache_write_microusd_per_million)],
    ["customer_cache_write_1h_microusd_per_million", opt(e.customer_cache_write_1h_microusd_per_million)],
    ["customer_media", mediaJson(e.customer_media)],
    ["unit", opt(e.unit)],
    ["usage", usageJson(e.usage)],
    ["raw_usage", toJsonString(e.raw_usage)],
    ["provider_endpoint", toJsonString(e.provider_endpoint)],
    ["provider_workspace", toJsonString(e.provider_workspace)],
    ["quote", e.quote === null ? "null" : quoteJson(e.quote)],
    ["platform_fee_bps", opt(e.platform_fee_bps)],
    ["client_protocol", opt(e.client_protocol)],
    ["service_tier", e.service_tier == null ? undefined : toJsonString(e.service_tier)],
    ["long_context", e.long_context === true ? "true" : undefined],
    ["customer_tool_prices", toolMapJson(e.customer_tool_prices, false)],
    ["tool_call_max_uses", toolMaxUsesJson(e.tool_call_max_uses)],
    ["customer_input_media_prices", inputMediaMapJson(e.customer_input_media_prices, false)],
    ["output_cap", e.output_cap === undefined ? undefined : toJsonString(e.output_cap)],
    ["settlement_mode", emitSettlementMode ? toJsonString(e.settlement_mode!) : undefined],
    ["private_pool_id", e.private_pool_id == null ? undefined : toJsonString(e.private_pool_id)],
    ["clearing_version", e.clearing_version == null ? undefined : toJsonString(e.clearing_version)],
  ]);
}

// ---------------------------------------------------------------------------------------------
// Prices.
// ---------------------------------------------------------------------------------------------

/** TokenRates: micro-USD per million tokens (or units). */
export interface TokenRates {
  readonly input: bigint;
  readonly cache_read: bigint;
  readonly cache_write: bigint;
  readonly cache_write_1h: bigint;
  readonly output: bigint;
  readonly image_input: bigint;
  readonly audio_input: bigint;
  readonly image_output: bigint;
  readonly audio_output: bigint;
  readonly unit: bigint;
}
const RATE_FIELDS = ["input", "output", "cache_read", "cache_write", "cache_write_1h", "image_input", "audio_input", "image_output", "audio_output", "unit"] as const;

/** `TokenRates::with_cache(..).with_media(media)`. */
export function tokenRates(input: bigint, output: bigint, cacheRead: bigint | null, cacheWrite: bigint | null, cacheWrite1h: bigint | null, media: MediaRates): TokenRates {
  const cache_write = cacheWrite ?? input;
  return {
    input,
    cache_read: cacheRead ?? input,
    cache_write,
    cache_write_1h: cacheWrite1h ?? cache_write,
    output,
    image_input: media.image_input_microusd_per_million ?? input,
    audio_input: media.audio_input_microusd_per_million ?? input,
    image_output: media.image_output_microusd_per_million ?? output,
    audio_output: media.audio_output_microusd_per_million ?? output,
    unit: media.unit_microusd_per_million ?? 0n,
  };
}

export function customerRates(e: FinalizationEvidence): TokenRates {
  return tokenRates(
    e.customer_input_microusd_per_million,
    e.customer_output_microusd_per_million,
    e.customer_cache_read_microusd_per_million,
    e.customer_cache_write_microusd_per_million,
    e.customer_cache_write_1h_microusd_per_million,
    e.customer_media,
  );
}

export function quoteRates(q: SupplierQuote): TokenRates {
  return tokenRates(q.input_microusd_per_million, q.output_microusd_per_million, q.cache_read_microusd_per_million, q.cache_write_microusd_per_million, q.cache_write_1h_microusd_per_million, q.media);
}

/** `customer_rate`: ceil(quote x (10000 + fee) / 10000), refused (amount) for a fee above 100% or a rate beyond u64. */
export function customerRate(quote: bigint, feeBps: bigint): bigint {
  if (feeBps > MAX_PLATFORM_FEE_BPS) refuse("amount");
  const scaled = quote * (10_000n + feeBps);
  const rate = (scaled + 9_999n) / 10_000n;
  return rate > U64_MAX ? refuse("amount") : rate;
}

const ceilMillion = (micro: bigint) => (micro + 999_999n) / 1_000_000n;
const whole = (micro: bigint) => {
  const w = ceilMillion(micro);
  return w > I64_MAX ? refuse("amount") : w;
};

function weighted(parts: readonly (readonly [bigint, bigint])[]): bigint {
  let total = 0n;
  for (const [tokens, rate] of parts) {
    total += tokens * rate;
    if (total > U128_MAX) refuse("amount");
  }
  return total;
}

const sub = (a: bigint, b: bigint) => (a >= b ? a - b : refuse("amount"));

function toolChargeOrThrow(calls: HostedToolCounts | undefined, prices: HostedToolPrices | undefined): bigint {
  if (calls === undefined) return 0n;
  let total = 0n;
  for (const k of EVIDENCE_HOSTED_TOOLS) {
    const count = calls[k];
    if (count === undefined || count === 0n) continue;
    if (count > I64_MAX) refuse("amount");
    const rate = prices?.[k];
    if (rate === undefined) return refuse("transition");
    const charge = count * rate;
    if (charge > I64_MAX) refuse("amount");
    total += charge;
    if (total > I64_MAX) refuse("amount");
  }
  return total;
}

function inputMediaChargeOrThrow(counts: InputMediaCounts | undefined, prices: InputMediaPrices | undefined): bigint {
  if (counts === undefined) return 0n;
  let total = 0n;
  for (const k of EVIDENCE_INPUT_MEDIA_KINDS) {
    const count = counts[k];
    if (count === undefined || count === 0n) continue;
    if (count > I64_MAX) refuse("amount");
    const rate = prices?.[k];
    if (rate === undefined) return refuse("transition");
    const charge = count * rate;
    if (charge > I64_MAX) refuse("amount");
    total += charge;
    if (total > I64_MAX) refuse("amount");
  }
  return total;
}

function usageCostOrThrow(u: UsageCounters, r: TokenRates, toolPrices?: HostedToolPrices, inputMediaPrices?: InputMediaPrices): bigint {
  const uncached = sub(sub(u.input_tokens, u.cache_read_input_tokens), u.cache_write_input_tokens);
  const textInput = sub(sub(uncached, u.image_input_tokens), u.audio_input_tokens);
  const textOutput = sub(sub(u.output_tokens, u.image_output_tokens), u.audio_output_tokens);
  const cacheWrite = sub(u.cache_write_input_tokens, u.cache_write_1h_input_tokens);
  const input = weighted([
    [textInput, r.input],
    [u.image_input_tokens, r.image_input],
    [u.audio_input_tokens, r.audio_input],
    [u.cache_read_input_tokens, r.cache_read],
    [cacheWrite, r.cache_write],
    [u.cache_write_1h_input_tokens, r.cache_write_1h],
  ]);
  const output = weighted([
    [textOutput, r.output],
    [u.image_output_tokens, r.image_output],
    [u.audio_output_tokens, r.audio_output],
  ]);
  // price_tokens (crates/gray-ledger/src/lib.rs): ceil(units x rate / 1e6), within i64.
  const units = whole(u.units * r.unit);
  const tools = toolChargeOrThrow(u.tool_calls, toolPrices);
  const inputMedia = inputMediaChargeOrThrow(u.input_media, inputMediaPrices);
  const sum = whole(input) + whole(output) + units + tools + inputMedia;
  return sum > I64_MAX ? refuse("amount") : sum;
}

/** `usage_cost`: the charge in micro-USD, or "amount" where the ledger refuses it. */
export function usageCost(u: UsageCounters, r: TokenRates, toolPrices?: HostedToolPrices, inputMediaPrices?: InputMediaPrices): bigint | "amount" {
  try {
    return usageCostOrThrow(u, r, toolPrices, inputMediaPrices);
  } catch (err) {
    if (err instanceof Refusal) return "amount";
    throw err;
  }
}

// ---------------------------------------------------------------------------------------------
// Native usage.
// ---------------------------------------------------------------------------------------------

/** Counters a vendor documents as nullable (safe_usage_counters NULLABLE). */
const NULLABLE = ["cache_creation_input_tokens", "cache_read_input_tokens"];
const SAFE_TOP = [
  "prompt_tokens",
  "completion_tokens",
  "total_tokens",
  "input_tokens",
  "output_tokens",
  "cache_creation_input_tokens",
  "cache_read_input_tokens",
  "prompt_cache_hit_tokens",
  "prompt_cache_miss_tokens",
  // Moonshot's top-level cached prompt counter, which billing reads when no other cache counter is reported.
  "cached_tokens",
  "promptTokenCount",
  "candidatesTokenCount",
  "totalTokenCount",
  "thoughtsTokenCount",
  "thinkingTokenCount",
  "cachedContentTokenCount",
  "toolUsePromptTokenCount",
  "images",
  "videos",
  "seconds",
  "characters",
  "requests",
];
const SAFE_NESTED: readonly (readonly [string, readonly string[]])[] = [
  ["prompt_tokens_details", ["cached_tokens", "cache_write_tokens", "audio_tokens", "image_tokens", "text_tokens"]],
  ["completion_tokens_details", ["reasoning_tokens", "audio_tokens", "image_tokens", "text_tokens", "accepted_prediction_tokens", "rejected_prediction_tokens"]],
  ["input_tokens_details", ["cached_tokens", "cache_write_tokens", "audio_tokens", "image_tokens", "text_tokens"]],
  ["input_token_details", ["audio_tokens", "text_tokens"]],
  ["output_tokens_details", ["reasoning_tokens", "thinking_tokens", "audio_tokens", "image_tokens", "text_tokens"]],
  ["cache_creation", ["ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens"]],
  ["server_tool_use", ["web_search_requests", "web_fetch_requests", "code_execution_requests"]],
  ["hosted_tool_calls", ["web_search", "google_search", "code_execution", "file_search"]],
  ["input_media", ["input_images", "input_video_seconds", "input_audio_seconds"]],
];
const SAFE_MODALITY_LISTS = ["promptTokensDetails", "candidatesTokensDetails", "cacheTokensDetails", "toolUsePromptTokensDetails"];
const MAX_USAGE_ITERATIONS = 32;
const ITERATION_TYPES = ["compaction", "message"] as const;
const ITERATION_COUNTERS = ["input_tokens", "output_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"] as const;
const ITERATION_CACHE_CREATION_FIELDS = ["ephemeral_5m_input_tokens", "ephemeral_1h_input_tokens"] as const;

function project(raw: Json, fields: readonly string[]): JsonObject {
  const out: JsonObject = {};
  for (const key of fields) {
    const v = get(raw, key);
    if (v !== undefined && (asU64(v) !== undefined || (v === null && NULLABLE.includes(key)))) out[key] = v;
  }
  return out;
}

/** `safe_usage_counters`: the native counters evidence may retain, and nothing else. */
export function safeUsageCounters(raw: Json): JsonObject {
  const out = project(raw, SAFE_TOP);
  for (const [key, fields] of SAFE_NESTED) {
    const v = get(raw, key);
    if (isObject(v)) {
      const p = project(v, fields);
      if (Object.keys(p).length > 0) out[key] = p;
    }
  }
  const iterations = asArray(get(raw, "iterations"));
  if (iterations !== undefined && iterations.length > 0) {
    const kept: JsonObject[] = [];
    for (const entry of iterations) {
      if (kept.length >= MAX_USAGE_ITERATIONS) break;
      if (!isObject(entry)) continue;
      const item = project(entry, ITERATION_COUNTERS);
      const typ = asStr(get(entry, "type"));
      if (typ !== undefined && (ITERATION_TYPES as readonly string[]).includes(typ)) item.type = typ;
      const split = get(entry, "cache_creation");
      if (isObject(split)) {
        const projectedSplit = project(split, ITERATION_CACHE_CREATION_FIELDS);
        if (Object.keys(projectedSplit).length > 0) item.cache_creation = projectedSplit;
      }
      if (Object.keys(item).length > 0) kept.push(item);
    }
    if (kept.length > 0) out.iterations = kept;
  }
  for (const key of SAFE_MODALITY_LISTS) {
    const entries = asArray(get(raw, key));
    if (entries === undefined) continue;
    let counted: [string, bigint][] = [];
    for (const entry of entries) {
      const modality = asStr(get(entry, "modality"));
      if (modality === undefined || !(GEMINI_MODALITIES as readonly string[]).includes(modality)) continue;
      const count = asU64(get(entry, "tokenCount"));
      if (count === undefined) continue;
      counted.push([modality, count]);
    }
    if (counted.length > GEMINI_MODALITIES.length) {
      const merged: [string, bigint][] = [];
      for (const [modality, count] of counted) {
        const m = merged.find(([name]) => name === modality);
        if (m) m[1] = m[1] + count > U64_MAX ? U64_MAX : m[1] + count;
        else merged.push([modality, count]);
      }
      counted = merged;
    }
    if (counted.length > 0) out[key] = counted.map(([modality, count]) => ({ modality, tokenCount: count }));
  }
  return out;
}

const counters = (over: Partial<UsageCounters>): UsageCounters => ({ ...ZERO, ...over });

/** Absent or null is unreported; anything else must be a u64. */
function optionalCount(parent: Json, key: string): bigint | null {
  const v = get(parent, key);
  if (v === undefined || v === null) return null;
  return asU64(v) ?? refuse("transition");
}
const requiredCount = (parent: Json, key: string) => optionalCount(parent, key) ?? refuse("transition");
function nestedCount(raw: Json, details: string, key: string): bigint | null {
  const v = get(raw, details);
  if (v === undefined || v === null) return null;
  return isObject(v) ? optionalCount(v, key) : refuse("transition");
}
const add = (a: bigint, b: bigint) => (a + b > U64_MAX ? refuse("amount") : a + b);

/** Absent is unreported; explicit null or non-u64 is refused (matching @gray/protocol `total_tokens`). */
function nonNullableOptionalCount(parent: Json, key: string): bigint | null {
  const v = get(parent, key);
  if (v === undefined) return null;
  return asU64(v) ?? refuse("transition");
}

/**
 * Self-proving, fail-closed output counter matching @gray/protocol `billedTokens` (2027-01-02
 * independent reasoning tokens), without changing the hashed `FinalizationEvidence` schema.
 */
function openAiBilledOutput(input: bigint, baseOut: bigint, reasoning: bigint | null, total: bigint | null): bigint {
  if (reasoning === null || reasoning === 0n) return baseOut;
  if (total === null) {
    if (reasoning > baseOut) refuse("transition");
    return baseOut;
  }
  const baseSum = add(input, baseOut);
  if (total <= baseSum) return baseOut;
  const withReasoning = add(baseSum, reasoning);
  if (total === withReasoning) return add(baseOut, reasoning);
  return refuse("transition");
}

function chat(raw: Json): UsageCounters {
  const detail = nestedCount(raw, "prompt_tokens_details", "cached_tokens");
  const hit = optionalCount(raw, "prompt_cache_hit_tokens");
  const top = optionalCount(raw, "cached_tokens");
  if (detail !== null && hit !== null && detail !== hit) refuse("transition");
  // Narrow parity rule with @gray/protocol billedTokens (2026-12-28): a top-level `cached_tokens` of
  // exactly 0 counts as unreported when `prompt_tokens_details.cached_tokens` or `prompt_cache_hit_tokens`
  // is above 0. No `hit + miss` sum check is added here so previously stored evidence validates as before.
  const effectiveTop = top === 0n && ((detail !== null && detail > 0n) || (hit !== null && hit > 0n)) ? null : top;
  if (effectiveTop !== null && ((detail !== null && effectiveTop !== detail) || (hit !== null && effectiveTop !== hit))) refuse("transition");
  const cacheRead = detail ?? hit ?? effectiveTop ?? 0n;
  const input = requiredCount(raw, "prompt_tokens");
  const baseOut = requiredCount(raw, "completion_tokens");
  const output = openAiBilledOutput(
    input,
    baseOut,
    nestedCount(raw, "completion_tokens_details", "reasoning_tokens"),
    nonNullableOptionalCount(raw, "total_tokens"),
  );
  return counters({
    input_tokens: input,
    output_tokens: output,
    cache_read_input_tokens: cacheRead,
    cache_write_input_tokens: nestedCount(raw, "prompt_tokens_details", "cache_write_tokens") ?? 0n,
  });
}

function responses(raw: Json): UsageCounters {
  const input = requiredCount(raw, "input_tokens");
  const baseOut = requiredCount(raw, "output_tokens");
  const output = openAiBilledOutput(
    input,
    baseOut,
    nestedCount(raw, "output_tokens_details", "reasoning_tokens"),
    nonNullableOptionalCount(raw, "total_tokens"),
  );
  return counters({
    input_tokens: input,
    output_tokens: output,
    cache_read_input_tokens: nestedCount(raw, "input_tokens_details", "cached_tokens") ?? 0n,
    cache_write_input_tokens: nestedCount(raw, "input_tokens_details", "cache_write_tokens") ?? 0n,
  });
}

function anthropicPass(raw: Json): UsageCounters {
  const cacheRead = optionalCount(raw, "cache_read_input_tokens") ?? 0n;
  const total = optionalCount(raw, "cache_creation_input_tokens");
  const input = requiredCount(raw, "input_tokens");
  const split = get(raw, "cache_creation");
  let uncached = input;
  let cacheWrite: bigint;
  let cacheWrite1h: bigint;
  if (isObject(split)) {
    const write1h = optionalCount(split, "ephemeral_1h_input_tokens") ?? 0n;
    const sum = add(optionalCount(split, "ephemeral_5m_input_tokens") ?? 0n, write1h);
    if (total !== null && total > sum) {
      // Writes the TTL split gives no TTL for (@gray/protocol `unsplitCacheWrites`, docs/supplier-accounting.md "Cache
      // writes the TTL split leaves out"): the remainder is 5-minute writes, so the writes are the vendor's total.
      cacheWrite = total;
      cacheWrite1h = write1h;
    } else if (total !== null && total < sum) {
      // A relay that counted the split's writes, all or part of them, inside `input_tokens` and
      // reported a cache-creation total below the split (`folded_cache_writes` in
      // crates/gray-protocol/src/usage_rules.rs, @gray/protocol `foldedCacheWrites`): the writes come
      // out of the input and the total together; a split the two cannot hold is refused.
      const reported = input + total;
      if (reported > U64_MAX || reported < sum) refuse("transition");
      uncached = reported - sum;
      cacheWrite = sum;
      cacheWrite1h = write1h;
    } else {
      cacheWrite = sum;
      cacheWrite1h = write1h;
    }
  } else if (split === undefined || split === null) {
    cacheWrite = total ?? 0n;
    cacheWrite1h = 0n;
  } else {
    return refuse("transition");
  }
  return counters({
    input_tokens: add(add(uncached, cacheRead), cacheWrite),
    output_tokens: requiredCount(raw, "output_tokens"),
    cache_read_input_tokens: cacheRead,
    cache_write_input_tokens: cacheWrite,
    cache_write_1h_input_tokens: cacheWrite1h,
  });
}

function anthropic(raw: Json): UsageCounters {
  const top = anthropicPass(raw);
  const iterations = get(raw, "iterations");
  if (iterations === undefined || iterations === null) return top;
  const entries = asArray(iterations);
  if (entries === undefined || entries.length > MAX_USAGE_ITERATIONS) refuse("transition");
  if (entries!.length === 0) return top;
  let sumInput = 0n;
  let sumOutput = 0n;
  let sumCacheRead = 0n;
  let sumCacheWrite = 0n;
  let sumCacheWrite1h = 0n;
  for (const entry of entries!) {
    if (!isObject(entry)) refuse("transition");
    const pass = anthropicPass(entry);
    sumInput = add(sumInput, pass.input_tokens);
    sumOutput = add(sumOutput, pass.output_tokens);
    sumCacheRead = add(sumCacheRead, pass.cache_read_input_tokens);
    sumCacheWrite = add(sumCacheWrite, pass.cache_write_input_tokens);
    sumCacheWrite1h = add(sumCacheWrite1h, pass.cache_write_1h_input_tokens);
  }
  const chosenOutput = sumOutput > top.output_tokens ? sumOutput : top.output_tokens;
  if (sumInput > top.input_tokens) {
    return counters({
      input_tokens: sumInput,
      output_tokens: chosenOutput,
      cache_read_input_tokens: sumCacheRead,
      cache_write_input_tokens: sumCacheWrite,
      cache_write_1h_input_tokens: sumCacheWrite1h,
    });
  }
  return { ...top, output_tokens: chosenOutput };
}

function gemini(raw: Json): UsageCounters {
  const prompt = requiredCount(raw, "promptTokenCount");
  const cacheRead = optionalCount(raw, "cachedContentTokenCount") ?? 0n;
  if (cacheRead > prompt) refuse("transition");
  const toolUsePrompt = optionalCount(raw, "toolUsePromptTokenCount") ?? 0n;
  const a = optionalCount(raw, "thoughtsTokenCount");
  const b = optionalCount(raw, "thinkingTokenCount");
  if (a !== null && b !== null && a !== b) refuse("transition");
  const thoughts = a ?? b ?? 0n;
  return counters({
    input_tokens: add(prompt, toolUsePrompt),
    output_tokens: add(optionalCount(raw, "candidatesTokenCount") ?? 0n, thoughts),
    cache_read_input_tokens: cacheRead,
  });
}

const GENERATION: Readonly<Record<string, (raw: Json) => UsageCounters>> = {
  open_ai_chat: chat,
  open_ai_responses: responses,
  anthropic_messages: anthropic,
  gemini,
};

/**
 * `generation_token_counters`: the billed counters of a generation protocol's native usage, the
 * refusal when they are missing, malformed or disagree, or undefined for a label that is not a
 * generation protocol.
 */
export function generationTokenCounters(protocol: string, raw: Json): UsageCounters | Refusal | undefined {
  const derive = Object.hasOwn(GENERATION, protocol) ? GENERATION[protocol] : undefined;
  if (derive === undefined) return undefined;
  try {
    return derive(raw);
  } catch (err) {
    if (err instanceof Refusal) return err;
    throw err;
  }
}

const withoutMedia = (u: UsageCounters): UsageCounters => ({ ...u, image_input_tokens: 0n, audio_input_tokens: 0n, image_output_tokens: 0n, audio_output_tokens: 0n });

function hasTokenCounters(e: FinalizationEvidence): boolean {
  const native = generationTokenCounters(e.protocol, e.raw_usage);
  if (native !== undefined) return !(native instanceof Refusal);
  const count = (key: string) => asU64(get(e.raw_usage, key));
  const tokens = (input: bigint, output: bigint) => counters({ input_tokens: input, output_tokens: output });
  const billed = withoutMedia(e.usage);
  const recomputes = (n: UsageCounters | undefined) => n !== undefined && sameCounters(n, billed);
  const pair = (input: string, output: string) => {
    const i = count(input);
    const o = count(output);
    return i === undefined || o === undefined ? undefined : tokens(i, o);
  };
  const inputOnly = (): UsageCounters | undefined => {
    if (["completion_tokens", "output_tokens"].some((k) => (count(k) ?? 0n) > 0n)) return undefined;
    const reported = ["prompt_tokens", "total_tokens", "input_tokens"].map(count).filter((n): n is bigint => n !== undefined);
    const input = reported[0];
    if (input === undefined) return undefined;
    const evidenced = count("prompt_tokens") !== undefined || count("total_tokens") !== undefined;
    return evidenced && reported.every((n) => n === input) ? tokens(input, 0n) : undefined;
  };
  switch (e.protocol) {
    case "open_ai_embeddings":
    case "rerank":
      return recomputes(inputOnly());
    case "system_one":
    case "open_ai_transcriptions":
    case "open_ai_translations":
      return recomputes(pair("input_tokens", "output_tokens"));
    case "open_ai_image_generations":
    case "open_ai_image_edits":
      return recomputes(pair("input_tokens", "output_tokens")) || geminiImageTokensBackTheCharge(e);
    case "open_ai_speech":
    case "open_ai_videos":
      return false;
    default:
      return recomputes(pair("prompt_tokens", "completion_tokens")) || recomputes(pair("input_tokens", "output_tokens")) || recomputes(inputOnly());
  }
}

/**
 * `gemini_image_tokens_back_the_charge`: a Gemini image vendor's `usageMetadata` recomputes the billed
 * tokens by the rule the gateway's image route bills them with: `promptTokenCount` in, the rest of
 * `totalTokenCount` (images and thoughts) out, never below `candidatesTokenCount` (zero when absent:
 * Gemini leaves a zero count out, so an answer cut while it was still thinking reports a total and
 * no candidate count; main 4d6a482e), or `candidatesTokenCount` without a total. A prompt count
 * alone backs no billed output. Example: `{promptTokenCount 12, totalTokenCount 76}` backs 12 in and
 * 64 out; `{promptTokenCount 12}` backs nothing.
 */
function geminiImageTokensBackTheCharge(e: FinalizationEvidence): boolean {
  const count = (key: string) => asU64(get(e.raw_usage, key));
  const input = count("promptTokenCount");
  if (input === undefined) return false;
  const candidates = count("candidatesTokenCount");
  const total = count("totalTokenCount");
  let output: bigint | undefined;
  if (total === undefined) output = candidates;
  else output = total >= input && total - input >= (candidates ?? 0n) ? total - input : undefined;
  if (output === undefined) return false;
  const billed = { ...e.usage, image_input_tokens: 0n, image_output_tokens: 0n };
  return sameCounters(billed, counters({ input_tokens: input, output_tokens: output }));
}

// ---------------------------------------------------------------------------------------------
// validate
// ---------------------------------------------------------------------------------------------

const label = (s: string): boolean => isLabel(s);

function validateOrThrow(e: FinalizationEvidence, amount: bigint, options?: EvidenceCheckOptions): bigint | null {
  const raw = e.raw_usage;
  if (
    [e.model, e.protocol, e.price_version, e.provider_endpoint, e.provider_workspace].some((s) => !label(s)) ||
    !isObject(raw) ||
    Object.keys(raw).length === 0 ||
    !(hasTokenCounters(e) || e.unit !== null) ||
    !jsonEqual(safeUsageCounters(raw), raw) ||
    (e.client_protocol !== null && (!label(e.client_protocol) || e.client_protocol === e.protocol)) ||
    utf8Length(storedEvidence(e)) > MAX_EVIDENCE_BYTES
  ) {
    refuse("transition");
  }
  if (e.unit !== null && (!(BILLING_UNITS as readonly string[]).includes(e.unit) || asU64(get(raw, e.unit)) !== e.usage.units)) refuse("transition");
  if (
    e.usage.units > 0n &&
    (e.unit === null || e.customer_media.unit_microusd_per_million === null || (e.quote !== null && e.quote.media.unit_microusd_per_million === null))
  ) {
    refuse("transition");
  }
  if ((e.customer_media.unit_microusd_per_million !== null && e.unit === null) || (e.unit !== null && countsTokens(e.usage))) refuse("transition");
  // A stated output cap bounds the billed output, whatever was reported.
  if (e.output_cap !== undefined && e.usage.output_tokens > e.output_cap) refuse("transition");
  if (e.unit === null) {
    const native = generationTokenCounters(e.protocol, raw);
    if (native instanceof Refusal) throw native;
    if (native !== undefined && !sameCounters(native, withoutMedia(e.usage)) && !cappedAtOutput(native, withoutMedia(e.usage), e.output_cap)) refuse("transition");
  }
  if (e.tool_call_max_uses !== undefined) {
    for (const k of EVIDENCE_HOSTED_TOOLS) {
      if (!Object.hasOwn(e.tool_call_max_uses, k)) continue;
      const cap = e.tool_call_max_uses[k];
      if (cap === null) {
        if ((e.usage.tool_calls?.[k] ?? 0n) === 0n) refuse("transition");
      } else if (typeof cap === "bigint") {
        if (cap === 0n) refuse("transition");
        if (cap > I64_MAX) refuse("amount");
      }
    }
  }
  if (e.usage.tool_calls !== undefined) {
    for (const k of EVIDENCE_HOSTED_TOOLS) {
      const count = e.usage.tool_calls[k];
      if (count === undefined || count === 0n) continue;
      if (count > I64_MAX) refuse("amount");
      let rawCount: bigint | undefined;
      if (e.protocol === "anthropic_messages") {
        const stu = get(raw, "server_tool_use");
        if (k === "web_search") rawCount = asU64(get(stu, "web_search_requests"));
        else if (k === "code_execution") rawCount = asU64(get(stu, "code_execution_requests"));
      }
      if (rawCount === undefined) {
        rawCount = asU64(get(get(raw, "hosted_tool_calls"), k));
      }
      // Billed count must equal rawCount, except when `tool_call_max_uses[k]` is explicitly `null`
      // (emitted only when an unbounded hosted tool exceeded `DEFAULT_UNBOUNDED_TOOL_USES` and was
      // capped to exactly `DEFAULT_UNBOUNDED_TOOL_USES`). Absent `tool_call_max_uses` (all uncapped
      // tools, explicit `max_uses`, and legacy evidence) or explicit numeric limits never permit
      // silent capping to 20.
      const declaredMax = e.tool_call_max_uses !== undefined && Object.hasOwn(e.tool_call_max_uses, k) ? e.tool_call_max_uses[k] : undefined;
      let validCount = false;
      if (rawCount !== undefined) {
        if (declaredMax === null) {
          validCount = rawCount > DEFAULT_UNBOUNDED_TOOL_USES && count === DEFAULT_UNBOUNDED_TOOL_USES;
        } else if (typeof declaredMax === "bigint") {
          validCount = count === rawCount && count <= declaredMax;
        } else {
          validCount = count === rawCount;
        }
      }
      if (!validCount) refuse("transition");
    }
  }
  const allowedInputMedia: readonly EvidenceInputMediaKind[] =
    e.protocol === "open_ai_videos"
      ? EVIDENCE_INPUT_MEDIA_KINDS
      : e.protocol === "open_ai_image_edits"
        ? IMAGE_EDIT_INPUT_MEDIA_KINDS
        : [];
  const hasInputMediaTerms =
    e.usage.input_media !== undefined ||
    e.customer_input_media_prices !== undefined ||
    e.quote?.input_media_prices !== undefined;
  if (hasInputMediaTerms) {
    if (allowedInputMedia.length === 0) refuse("transition");
    if (e.protocol === "open_ai_image_edits" && e.unit !== "images") refuse("transition");
    for (const map of [e.usage.input_media, e.customer_input_media_prices, e.quote?.input_media_prices]) {
      if (map === undefined) continue;
      for (const k of EVIDENCE_INPUT_MEDIA_KINDS) {
        if (map[k] !== undefined && !allowedInputMedia.includes(k)) refuse("transition");
      }
    }
  }
  if (e.usage.input_media !== undefined) {
    const rawInputMedia = get(raw, "input_media");
    for (const k of EVIDENCE_INPUT_MEDIA_KINDS) {
      const count = e.usage.input_media[k];
      if (count === undefined || count === 0n) continue;
      if (count > I64_MAX) refuse("amount");
      const rawCount = asU64(get(rawInputMedia, k));
      if (rawCount !== count) refuse("transition");
    }
  }
  for (const k of COUNTERS) if (e.usage[k] > I64_MAX) refuse("amount");
  if (amount < 0n || usageCostOrThrow(e.usage, customerRates(e), e.customer_tool_prices, e.customer_input_media_prices) !== amount) refuse("amount");
  const policy = options?.settlementPolicy;
  if (policy === undefined) {
    if (e.settlement_mode !== undefined && e.settlement_mode !== "public") refuse("conflict");
    if (e.private_pool_id != null || e.clearing_version != null) refuse("conflict");
  } else if (e.settlement_mode !== undefined && !policy.isKnownMode(e.settlement_mode)) {
    refuse("conflict");
  }
  const skipQuoteFeeCheck = policy !== undefined && policy.skipsQuoteFeeCheck(e.settlement_mode, e.protocol);
  if (e.platform_fee_bps !== null && !skipQuoteFeeCheck) {
    if (e.quote === null) refuse("conflict");
    const q = quoteRates(e.quote!);
    const c = customerRates(e);
    for (const k of RATE_FIELDS) if (customerRate(q[k], e.platform_fee_bps) !== c[k]) refuse("conflict");
    const qt = e.quote!.tool_prices ?? {};
    const ct = e.customer_tool_prices ?? {};
    for (const k of EVIDENCE_HOSTED_TOOLS) {
      const qp = qt[k];
      const cp = ct[k];
      if ((qp === undefined) !== (cp === undefined)) refuse("conflict");
      if (qp !== undefined && customerRate(qp, e.platform_fee_bps) !== cp) refuse("conflict");
    }
    const qm = e.quote!.input_media_prices ?? {};
    const cm = e.customer_input_media_prices ?? {};
    for (const k of EVIDENCE_INPUT_MEDIA_KINDS) {
      const qp = qm[k];
      const cp = cm[k];
      if ((qp === undefined) !== (cp === undefined)) refuse("conflict");
      if (qp !== undefined && customerRate(qp, e.platform_fee_bps) !== cp) refuse("conflict");
    }
  }
  let payable: bigint | null = null;
  if (e.quote !== null) {
    const q = e.quote;
    if (
      !label(q.offer_id) ||
      q.offer_version === 0n ||
      q.model !== e.model ||
      q.protocol !== e.protocol ||
      q.provider_endpoint !== e.provider_endpoint ||
      q.provider_workspace !== e.provider_workspace
    ) {
      refuse("conflict");
    }
    payable = usageCostOrThrow(e.usage, quoteRates(q), q.tool_prices, q.input_media_prices);
  }
  if (policy !== undefined) {
    const modeCheck = policy.validateRow({
      protocol: e.protocol,
      settlementMode: e.settlement_mode,
      privatePoolId: e.private_pool_id ?? null,
      clearingVersion: e.clearing_version ?? null,
      platformFeeBps: e.platform_fee_bps,
      hasQuote: e.quote !== null,
      amount,
      payable,
    });
    if (!modeCheck.ok) refuse(modeCheck.code);
  } else if (payable !== null && payable > amount) {
    refuse("amount");
  }
  return payable;
}

/** `FinalizationEvidence::validate(amount)`: the supplier's payable (null without a quote), or why the ledger refuses. */
export function validateEvidence(
  e: FinalizationEvidence,
  amount: bigint,
  options?: EvidenceCheckOptions,
): { readonly payable: bigint | null } | { readonly refused: RefusalKind } {
  try {
    return { payable: validateOrThrow(e, amount, options) };
  } catch (err) {
    if (err instanceof Refusal) return { refused: err.kind };
    throw err;
  }
}

/** What the ledger makes of a completion's evidence text and its charge (`UsageAccrual::new`). */
export type EvidenceCheck =
  | { readonly parsed: false }
  | { readonly parsed: true; readonly stored: string; readonly refused: RefusalKind }
  | {
      readonly parsed: true;
      readonly stored: string;
      readonly refused: null;
      readonly provider: string;
      readonly payable: bigint | null;
      readonly inputTokens: bigint;
      readonly outputTokens: bigint;
      readonly settlementMode: string;
      readonly privatePoolId: string | null;
      readonly clearingVersion: bigint | null;
    };

/**
 * The evidence `text` of a charge of `amount` micro-USD as the ledger takes it: read as
 * FinalizationEvidence, the JSON it would store, and the accrual it would record, from the
 * evidence alone: the supplier (`provider_workspace`), the payable (`validate`) and the tokens.
 */
export function checkEvidence(text: string, amount: bigint, options?: EvidenceCheckOptions): EvidenceCheck {
  const e = parseEvidence(text, options);
  if (e === null) return { parsed: false };
  const stored = storedEvidence(e);
  const v = validateEvidence(e, amount, options);
  if ("refused" in v) return { parsed: true, stored, refused: v.refused };
  return {
    parsed: true,
    stored,
    refused: null,
    provider: e.provider_workspace,
    payable: v.payable,
    inputTokens: e.usage.input_tokens,
    outputTokens: e.usage.output_tokens,
    settlementMode: e.settlement_mode ?? "public",
    privatePoolId: e.private_pool_id ?? null,
    clearingVersion: e.clearing_version ?? null,
  };
}
