/**
 * Pure private rate overlay mechanism: snapshot schema validation, deterministic per-workspace
 * request resolution, pass-through customer rate computation, and supplier-blind `price_version`
 * hashing.
 *
 * Pure agency pass-through invariant: customer rates derive from overlay supplier rates as
 * `ceil(supplierRate * (10_000 + feeBps) / 10_000)` with `0 <= feeBps <= 10_000`, so
 * `customerRate >= supplierRate` and therefore `payable <= charge` holds unconditionally.
 */

import { compareUtf8, toJsonString, type SerdeObject } from "@gray/json";
import { isGeneration, isProtocol, type Protocol } from "@gray/protocol";
import {
  MAX_PRIVATE_POOL_FEE_BPS,
  MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION,
  POOL_MEMBERSHIP_STATUSES,
  POOL_PRICING_MODES,
  PRIVATE_POOLS_SNAPSHOT_MAX_BYTES,
  PRIVATE_POOL_STATUSES,
  RATE_OVERLAY_PROTOCOLS,
  type PoolMembershipStatus,
  type PoolPricingMode,
  type PrivatePoolStatus,
  type RateOverlayProtocol,
} from "./rate-overlay-constants.ts";

export {
  MAX_PRIVATE_POOL_FEE_BPS,
  MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION,
  POOL_MEMBERSHIP_STATUSES,
  POOL_PRICING_MODES,
  PRIVATE_POOLS_SNAPSHOT_MAX_BYTES,
  PRIVATE_POOL_STATUSES,
  RATE_OVERLAY_PROTOCOLS,
  type PoolMembershipStatus,
  type PoolPricingMode,
  type PrivatePoolStatus,
  type RateOverlayProtocol,
};

const MAX_PRIVATE_POOL_RATE_BIGINT = BigInt(MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION);

/** Canonical schema tag for supplier-blind private overlay `price_version` payloads. */
export const PRIVATE_OVERLAY_PRICE_VERSION_SCHEMA = "private-pool-overlay-v1" as const;

const SAFE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const MODEL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._:@+/-]{0,255}$/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f-\u009f]/;
const ENCODER = new TextEncoder();

/** Private rate overlays cover text-token generation protocols only (media unit protocols require media price versioning). */
export function isRateOverlayProtocol(value: unknown): value is Protocol {
  return isProtocol(value) && isGeneration(value);
}

/** One negotiated supplier route entry inside a private rate overlay pool. */
export interface PrivateRouteOverlay {
  readonly endpointId: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly inputMicrousdPerMillion: number;
  readonly outputMicrousdPerMillion: number;
  readonly cacheReadMicrousdPerMillion: number | null;
  readonly cacheWriteMicrousdPerMillion: number | null;
  readonly cacheWrite1hMicrousdPerMillion: number | null;
}

/** Workspace enrollment in a private rate overlay pool with deterministic priority (lower value wins). */
export interface PrivatePoolMemberWorkspace {
  readonly workspaceId: string;
  /** Non-negative safe integer; ascending order determines pool precedence. */
  readonly priority: number;
}

/** Active uniform customer tariff entry published in a uniform-tariff snapshot pool. */
export interface UniformTariffPrice {
  readonly model: string;
  readonly protocol: Protocol;
  /** Strictly positive monotonic tariff version (`>= 1`). */
  readonly tariffVersion: number;
  /** Strictly positive uniform customer input rate in micro-USD per million tokens (`>= 1`). */
  readonly inputMicrousdPerMillion: number;
  /** Strictly positive uniform customer output rate in micro-USD per million tokens (`>= 1`). */
  readonly outputMicrousdPerMillion: number;
  /** Optional strictly positive cache-read rate (`<= inputMicrousdPerMillion`); `null` falls back to `input`. */
  readonly cacheReadMicrousdPerMillion: number | null;
  /** Optional strictly positive 5-minute cache-write rate; `null` falls back to `input`. */
  readonly cacheWriteMicrousdPerMillion: number | null;
  /** Optional strictly positive 1-hour cache-write rate; `null` falls back to `cacheWrite` / `input`. */
  readonly cacheWrite1hMicrousdPerMillion: number | null;
}

/** One (model, protocol) pair a pool prices (`PrivatePoolOverlay.coverage`). */
export interface PrivatePoolCoverageKey {
  readonly model: string;
  readonly protocol: Protocol;
}

/** Normalized private rate overlay record stored in snapshots and validated before publishing. */
export interface PrivatePoolOverlay {
  readonly id: string;
  readonly name: string;
  readonly status: PrivatePoolStatus;
  readonly feeBps: number;
  /**
   * Every (model, protocol) pair the pool has an overlay row for, active or paused (jobs `loadEligiblePrivatePools`).
   * A member's request for a pair outside it is not the pool's and routes as a non-member's. Absent on a pool written
   * by jobs before this field: the resolver then reads the pool by the rule before it (a pool with no active overlay
   * refuses every model).
   */
  readonly coverage?: readonly PrivatePoolCoverageKey[];
  /** Set only on a pool whose RFQ allows public fallback (`dark_pool_rfqs.fallback_to_public`). */
  readonly fallbackToPublic?: true;
  /**
   * Set only beside `fallbackToPublic`, on a pool an RFQ requiring confidential delivery made
   * (`dark_pool_rfqs.requires_tee_zdr`): its fallback may use confidential (TEE) routes alone, else it is refused.
   */
  readonly fallbackConfidentialOnly?: true;
  /**
   * Set only on the paused stubs the size budget publishes (`privatePoolStubs`): their coverage is unknown, so a
   * member is refused for every model no other pool covers.
   */
  readonly stub?: true;
  /**
   * Set only by lane-bridge on its paused stub of a pool the lane cannot price (a clearing pool, `sanitizedPools`), never
   * by jobs: a fallback the stub allows is recorded `pool_lane_unpriceable`, so a lane pricing gap reads apart from a
   * buyer's pause. A stub without it (an older bridge) records `pool_paused`.
   */
  readonly laneUnpriceable?: true;
  /** Omitted on `"overlay"` pools for rolling wire compatibility; set to `"uniform_tariff"` on uniform-tariff pools. */
  readonly pricingMode?: PoolPricingMode;
  /** Authoritative pool-level tariff version (`>= 1`). Present only when `pricingMode === "uniform_tariff"`. */
  readonly tariffVersion?: number;
  /** Configured daily loss cap in micro-USD (`>= 0`). Present only when `pricingMode === "uniform_tariff"`. */
  readonly dailyLossCapMicrousd?: number;
  /** Active uniform customer tariffs. Present only when `pricingMode === "uniform_tariff"`. */
  readonly uniformTariffs?: readonly UniformTariffPrice[];
  readonly routeOverlays: readonly PrivateRouteOverlay[];
  readonly memberWorkspaces: readonly PrivatePoolMemberWorkspace[];
}

export type RateOverlayValidationErrorCode =
  | "invalid_id"
  | "invalid_name"
  | "invalid_status"
  | "invalid_fee_bps"
  | "invalid_pricing_mode"
  | "invalid_tariff_version"
  | "invalid_daily_loss_cap"
  | "invalid_uniform_tariffs"
  | "duplicate_uniform_tariff"
  | "tariff_rate_must_be_positive"
  | "invalid_route_overlays"
  | "duplicate_route_overlay"
  | "invalid_endpoint_id"
  | "invalid_model"
  | "invalid_protocol"
  | "invalid_rate"
  | "rate_exceeds_max"
  | "cache_read_exceeds_input"
  | "invalid_member_workspaces"
  | "duplicate_member_workspace"
  | "invalid_workspace_id"
  | "invalid_priority"
  | "invalid_coverage"
  | "duplicate_coverage"
  | "invalid_fallback_to_public"
  | "invalid_fallback_confidential_only"
  | "invalid_stub"
  | "invalid_lane_unpriceable";

export interface RateOverlayValidationError {
  readonly field: string;
  readonly code: RateOverlayValidationErrorCode;
  readonly message: string;
}

export type RateOverlayValidationResult =
  | { readonly ok: true; readonly value: PrivatePoolOverlay }
  | { readonly ok: false; readonly errors: readonly RateOverlayValidationError[] };

export type PrivatePoolResolution =
  | { readonly kind: "public" }
  | {
      readonly kind: "overlay";
      readonly poolId: string;
      readonly feeBps: number;
      readonly status: PrivatePoolStatus;
      readonly routeOverlays: readonly PrivateRouteOverlay[];
    };

/**
 * Which public routes a fallback may use: any, or confidential (TEE) routes alone (`fallbackConfidentialOnly`).
 */
export type PrivatePoolFallbackRoutes = "any" | "confidential";

/**
 * What `resolvePrivatePoolEntry` returns. A private result (`overlay` or `uniform_tariff` with routes) carries
 * `publicFallback` when the pool allows public fallback and the caller takes it: the gateway then serves the model
 * publicly, on the routes it names, when the pool's candidate routes come out empty after filtering, instead of
 * refusing it.
 */
export type PrivatePoolEntryResolution =
  | { readonly kind: "public" }
  | {
      readonly kind: "overlay";
      readonly poolId: string;
      readonly feeBps: number;
      readonly status: PrivatePoolStatus;
      readonly routeOverlays: readonly PrivateRouteOverlay[];
      readonly publicFallback?: PrivatePoolFallbackRoutes;
    }
  | {
      readonly kind: "uniform_tariff";
      readonly poolId: string;
      readonly status: PrivatePoolStatus;
      readonly tariffVersion: number | null;
      readonly dailyLossCapMicrousd: number | null;
      readonly tariff: UniformTariffPrice | null;
      readonly routeOverlays: readonly PrivateRouteOverlay[];
      readonly publicFallback?: PrivatePoolFallbackRoutes;
    }
  | {
      /** The pool covers the pair but cannot serve it, and allows public fallback: plain public routing and price. */
      readonly kind: "public_fallback";
      readonly poolId: string;
      readonly reason: PrivatePoolFallbackReason;
      /** The public routes the fallback may use. */
      readonly routes: PrivatePoolFallbackRoutes;
    };

/**
 * Why the resolver let a covered request go public: the pool, or every overlay row for the pair, is paused
 * (`pool_paused`), or the pool is lane-bridge's stub of a pool the lane cannot price (`pool_lane_unpriceable`,
 * `PrivatePoolOverlay.laneUnpriceable`). Members of @gray/routing `ROUTING_POOL_FALLBACK_REASONS`
 * (`routing.pool_fallback.reason`); the gateway adds the others, `pool_no_active_supply` when the pool's candidate routes
 * come out empty and `pool_capacity_saturated` when its reservation is refused at admission.
 */
export type PrivatePoolFallbackReason = "pool_paused" | "pool_lane_unpriceable";

/** Customer rate input accepted by `privateOverlayPriceVersionInput` / `privateOverlayPriceVersion`. */
export interface PrivateOverlayCustomerRates {
  readonly inputMicrousdPerMillion: bigint | number;
  readonly outputMicrousdPerMillion: bigint | number;
  readonly cacheReadMicrousdPerMillion?: bigint | number | null;
  readonly cacheWriteMicrousdPerMillion?: bigint | number | null;
  readonly cacheWrite1hMicrousdPerMillion?: bigint | number | null;
}

/** Effective customer rates with every fallback applied (cache read/write -> input, 1h write -> write). */
export interface PrivateOverlayEffectiveCustomerRates {
  readonly inputMicrousdPerMillion: bigint;
  readonly outputMicrousdPerMillion: bigint;
  readonly cacheReadMicrousdPerMillion: bigint;
  readonly cacheWriteMicrousdPerMillion: bigint;
  readonly cacheWrite1hMicrousdPerMillion: bigint;
}

/**
 * Canonical supplier-blind payload hashed to produce a private overlay `price_version`.
 *
 * Intentionally carries ZERO supplier-identifying fields (`offer_id`, `offer_version`,
 * `endpoint_id`, `supplier_workspace_id`, supplier base rates, or `platform_fee_bps`) so two
 * different suppliers serving identical effective customer rates inside the same pool yield the
 * exact same `price_version` digest.
 */
export interface PrivateOverlayPriceVersionPayload {
  readonly schema: typeof PRIVATE_OVERLAY_PRICE_VERSION_SCHEMA;
  readonly pool_id: string;
  readonly model: string;
  readonly protocol: Protocol;
  readonly input_microusd_per_million: bigint;
  readonly output_microusd_per_million: bigint;
  readonly cache_read_microusd_per_million: bigint;
  readonly cache_write_microusd_per_million: bigint;
  readonly cache_write_1h_microusd_per_million: bigint;
}

function isNonNegativeSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isPositiveSafeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

function normalizeZero(value: number): number {
  return value === 0 ? 0 : value;
}

function normalizeNullableZero(value: number | null): number | null {
  return value === null ? null : normalizeZero(value);
}

function isValidFeeBps(value: unknown): value is number {
  return isNonNegativeSafeInteger(value) && value <= MAX_PRIVATE_POOL_FEE_BPS;
}

function isValidSupplierRate(value: unknown): value is number {
  return isNonNegativeSafeInteger(value) && value <= MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION;
}

function toRateBigInt(value: bigint | number, field: string, maxRate: bigint = MAX_PRIVATE_POOL_RATE_BIGINT): bigint {
  if (typeof value === "bigint") {
    if (value < 0n || value > maxRate) {
      throw new RangeError(`${field} must be in 0..${maxRate}, got ${value}`);
    }
    return value;
  }
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || BigInt(value) > maxRate) {
    throw new RangeError(`${field} must be a non-negative integer <= ${maxRate}, got ${String(value)}`);
  }
  return BigInt(value);
}

/**
 * Pure agency pass-through rate: `ceil(supplierRate * (10_000 + feeBps) / 10_000)`.
 * Guaranteed `>= supplierRate` for every valid `feeBps` in `0..10_000`, preserving `payable <= charge`.
 */
export function computePrivateCustomerRate(supplierRateMicrousdPerMillion: bigint | number, feeBps: number): bigint {
  const rate = toRateBigInt(supplierRateMicrousdPerMillion, "supplierRateMicrousdPerMillion", MAX_PRIVATE_POOL_RATE_BIGINT);
  if (!isValidFeeBps(feeBps)) {
    throw new RangeError(`feeBps must be an integer in 0..${MAX_PRIVATE_POOL_FEE_BPS}, got ${String(feeBps)}`);
  }
  const numerator = rate * BigInt(10_000 + feeBps);
  return (numerator + 9_999n) / 10_000n;
}

/**
 * Maximum valid effective customer rate in micro-USD per million tokens:
 * `computePrivateCustomerRate(MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION, MAX_PRIVATE_POOL_FEE_BPS)` (`2_000_000_000_000n`).
 */
export const MAX_PRIVATE_POOL_CUSTOMER_RATE_BIGINT = computePrivateCustomerRate(
  MAX_PRIVATE_POOL_RATE_BIGINT,
  MAX_PRIVATE_POOL_FEE_BPS,
);

/** Computes effective customer token rates for a `PrivateRouteOverlay` at `feeBps` with cache fallbacks applied. */
export function privateOverlayCustomerRates(
  route: Pick<
    PrivateRouteOverlay,
    | "inputMicrousdPerMillion"
    | "outputMicrousdPerMillion"
    | "cacheReadMicrousdPerMillion"
    | "cacheWriteMicrousdPerMillion"
    | "cacheWrite1hMicrousdPerMillion"
  >,
  feeBps: number,
): PrivateOverlayEffectiveCustomerRates {
  const input = computePrivateCustomerRate(route.inputMicrousdPerMillion, feeBps);
  const output = computePrivateCustomerRate(route.outputMicrousdPerMillion, feeBps);
  const cacheRead =
    route.cacheReadMicrousdPerMillion === null ? input : computePrivateCustomerRate(route.cacheReadMicrousdPerMillion, feeBps);
  const cacheWrite =
    route.cacheWriteMicrousdPerMillion === null ? input : computePrivateCustomerRate(route.cacheWriteMicrousdPerMillion, feeBps);
  const cacheWrite1h =
    route.cacheWrite1hMicrousdPerMillion === null ? cacheWrite : computePrivateCustomerRate(route.cacheWrite1hMicrousdPerMillion, feeBps);
  return Object.freeze({
    inputMicrousdPerMillion: input,
    outputMicrousdPerMillion: output,
    cacheReadMicrousdPerMillion: cacheRead,
    cacheWriteMicrousdPerMillion: cacheWrite,
    cacheWrite1hMicrousdPerMillion: cacheWrite1h,
  });
}

function validateRateBounds(
  rate: unknown,
  nullable: boolean,
  field: string,
  errors: RateOverlayValidationError[],
): void {
  if (rate === null) {
    if (!nullable) {
      errors.push({ field, code: "invalid_rate", message: `${field} must be a non-negative safe integer` });
    }
    return;
  }
  if (typeof rate !== "number" || !Number.isSafeInteger(rate) || rate < 0) {
    errors.push({ field, code: "invalid_rate", message: `${field} must be a non-negative safe integer` });
    return;
  }
  if (rate > MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION) {
    errors.push({
      field,
      code: "rate_exceeds_max",
      message: `${field} (${rate}) exceeds MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION (${MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION})`,
    });
  }
}

/**
 * Validates one `PrivateRouteOverlay` against rate integer bounds, `MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION`,
 * and `cacheRead <= input` hold-sizing soundness.
 */
export function validatePrivateRouteOverlayRates(
  route: PrivateRouteOverlay,
  fieldPrefix = "routeOverlay",
): readonly RateOverlayValidationError[] {
  const errors: RateOverlayValidationError[] = [];
  validateRateBounds(route.inputMicrousdPerMillion, false, `${fieldPrefix}.inputMicrousdPerMillion`, errors);
  validateRateBounds(route.outputMicrousdPerMillion, false, `${fieldPrefix}.outputMicrousdPerMillion`, errors);
  validateRateBounds(route.cacheReadMicrousdPerMillion, true, `${fieldPrefix}.cacheReadMicrousdPerMillion`, errors);
  validateRateBounds(route.cacheWriteMicrousdPerMillion, true, `${fieldPrefix}.cacheWriteMicrousdPerMillion`, errors);
  validateRateBounds(route.cacheWrite1hMicrousdPerMillion, true, `${fieldPrefix}.cacheWrite1hMicrousdPerMillion`, errors);

  // Hold-sizing soundness (matches offers.ts / snapshot/src/offers.ts): cache reads may not exceed input rate.
  const validInput = isValidSupplierRate(route.inputMicrousdPerMillion) ? route.inputMicrousdPerMillion : null;
  if (
    validInput !== null &&
    route.cacheReadMicrousdPerMillion !== null &&
    isValidSupplierRate(route.cacheReadMicrousdPerMillion) &&
    route.cacheReadMicrousdPerMillion > validInput
  ) {
    errors.push({
      field: `${fieldPrefix}.cacheReadMicrousdPerMillion`,
      code: "cache_read_exceeds_input",
      message: `${fieldPrefix}.cacheReadMicrousdPerMillion (${route.cacheReadMicrousdPerMillion}) cannot exceed inputMicrousdPerMillion (${validInput})`,
    });
  }

  return Object.freeze(errors);
}

function validatePositiveTariffRate(
  rate: unknown,
  nullable: boolean,
  field: string,
  errors: RateOverlayValidationError[],
): number | null {
  if (rate === null) {
    if (!nullable) {
      errors.push({ field, code: "invalid_rate", message: `${field} must be a positive safe integer` });
    }
    return null;
  }
  if (typeof rate !== "number" || !Number.isSafeInteger(rate) || rate < 0) {
    errors.push({ field, code: "invalid_rate", message: `${field} must be a positive safe integer` });
    return null;
  }
  if (rate === 0) {
    errors.push({ field, code: "tariff_rate_must_be_positive", message: `${field} must be strictly positive (>= 1)` });
    return null;
  }
  if (rate > MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION) {
    errors.push({
      field,
      code: "rate_exceeds_max",
      message: `${field} (${rate}) exceeds MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION (${MAX_PRIVATE_POOL_RATE_MICROUSD_PER_MILLION})`,
    });
    return null;
  }
  return rate;
}

/**
 * Validates one `UniformTariffPrice` tariff entry: valid `(model, protocol)`, strictly positive
 * rates (`>= 1` micro-USD/M), `cacheRead <= input`, and (when required) `tariffVersion >= 1`.
 */
export function validateUniformTariffPrice(
  tariff: Omit<UniformTariffPrice, "tariffVersion"> & { readonly tariffVersion?: number },
  fieldPrefix = "uniformTariff",
  options?: { readonly requireVersion?: boolean },
): readonly RateOverlayValidationError[] {
  const errors: RateOverlayValidationError[] = [];
  if (typeof tariff.model !== "string" || !MODEL_ID_RE.test(tariff.model)) {
    errors.push({ field: `${fieldPrefix}.model`, code: "invalid_model", message: "invalid model id" });
  }
  if (!isRateOverlayProtocol(tariff.protocol)) {
    errors.push({
      field: `${fieldPrefix}.protocol`,
      code: "invalid_protocol",
      message: "protocol must be a text-token generation protocol (anthropic_messages, open_ai_chat, open_ai_responses, gemini)",
    });
  }
  if (options?.requireVersion !== false) {
    if (!isPositiveSafeInteger(tariff.tariffVersion)) {
      errors.push({
        field: `${fieldPrefix}.tariffVersion`,
        code: "invalid_tariff_version",
        message: `${fieldPrefix}.tariffVersion must be a positive safe integer (>= 1)`,
      });
    }
  } else if (tariff.tariffVersion !== undefined && !isPositiveSafeInteger(tariff.tariffVersion)) {
    errors.push({
      field: `${fieldPrefix}.tariffVersion`,
      code: "invalid_tariff_version",
      message: `${fieldPrefix}.tariffVersion must be a positive safe integer (>= 1)`,
    });
  }

  const input = validatePositiveTariffRate(tariff.inputMicrousdPerMillion, false, `${fieldPrefix}.inputMicrousdPerMillion`, errors);
  validatePositiveTariffRate(tariff.outputMicrousdPerMillion, false, `${fieldPrefix}.outputMicrousdPerMillion`, errors);
  const cacheRead = validatePositiveTariffRate(tariff.cacheReadMicrousdPerMillion, true, `${fieldPrefix}.cacheReadMicrousdPerMillion`, errors);
  validatePositiveTariffRate(tariff.cacheWriteMicrousdPerMillion, true, `${fieldPrefix}.cacheWriteMicrousdPerMillion`, errors);
  validatePositiveTariffRate(tariff.cacheWrite1hMicrousdPerMillion, true, `${fieldPrefix}.cacheWrite1hMicrousdPerMillion`, errors);

  if (input !== null && cacheRead !== null && cacheRead > input) {
    errors.push({
      field: `${fieldPrefix}.cacheReadMicrousdPerMillion`,
      code: "cache_read_exceeds_input",
      message: `${fieldPrefix}.cacheReadMicrousdPerMillion (${cacheRead}) cannot exceed inputMicrousdPerMillion (${input})`,
    });
  }
  return Object.freeze(errors);
}

function compareRoutes(a: PrivateRouteOverlay, b: PrivateRouteOverlay): number {
  return compareUtf8(a.model, b.model) || compareUtf8(a.protocol, b.protocol) || compareUtf8(a.endpointId, b.endpointId);
}

function compareUniformTariffs(a: UniformTariffPrice, b: UniformTariffPrice): number {
  return compareUtf8(a.model, b.model) || compareUtf8(a.protocol, b.protocol);
}

function compareMembers(a: PrivatePoolMemberWorkspace, b: PrivatePoolMemberWorkspace): number {
  return a.priority - b.priority || compareUtf8(a.workspaceId, b.workspaceId);
}

/**
 * Strictly validates and normalizes a `PrivatePoolOverlay` record's schema and rate bounds.
 *
 * Returns a frozen, deterministically ordered `PrivatePoolOverlay` on success, or every validation
 * error encountered on failure. Fails closed on malformed IDs, invalid status, out-of-range `feeBps`,
 * duplicate routes/members, invalid priorities, and out-of-bounds or unsound rates.
 */
export function validateRateOverlayPool(pool: PrivatePoolOverlay): RateOverlayValidationResult {
  const errors: RateOverlayValidationError[] = [];

  if (typeof pool.id !== "string" || !SAFE_ID_RE.test(pool.id)) {
    errors.push({ field: "id", code: "invalid_id", message: "id must be 1..128 chars of A-Za-z0-9._:- starting with alphanumeric" });
  }
  if (typeof pool.name !== "string" || pool.name.trim().length === 0 || pool.name.length > 128 || CONTROL_CHAR_RE.test(pool.name)) {
    errors.push({ field: "name", code: "invalid_name", message: "name must be 1..128 printable characters" });
  }
  if (typeof pool.status !== "string" || !(PRIVATE_POOL_STATUSES as readonly string[]).includes(pool.status)) {
    errors.push({ field: "status", code: "invalid_status", message: "status must be 'active' or 'paused'" });
  }
  const pricingModeRaw = pool.pricingMode;
  const pricingMode: PoolPricingMode =
    pricingModeRaw === undefined
      ? "overlay"
      : (POOL_PRICING_MODES as readonly string[]).includes(pricingModeRaw)
        ? pricingModeRaw
        : "overlay";
  if (pricingModeRaw !== undefined && !(POOL_PRICING_MODES as readonly string[]).includes(pricingModeRaw)) {
    errors.push({ field: "pricingMode", code: "invalid_pricing_mode", message: "pricingMode must be 'overlay' or 'uniform_tariff'" });
  }
  if (!isValidFeeBps(pool.feeBps)) {
    errors.push({
      field: "feeBps",
      code: "invalid_fee_bps",
      message: `feeBps must be a safe integer in 0..${MAX_PRIVATE_POOL_FEE_BPS}`,
    });
  } else if (pricingMode === "uniform_tariff" && pool.feeBps !== 0) {
    errors.push({
      field: "feeBps",
      code: "invalid_fee_bps",
      message: "uniform_tariff requires feeBps === 0",
    });
  }

  const normalizedTariffs: UniformTariffPrice[] = [];
  if (pricingMode === "uniform_tariff") {
    if (!isPositiveSafeInteger(pool.tariffVersion)) {
      errors.push({
        field: "tariffVersion",
        code: "invalid_tariff_version",
        message: "uniform_tariff requires positive safe integer tariffVersion >= 1",
      });
    }
    if (!isNonNegativeSafeInteger(pool.dailyLossCapMicrousd)) {
      errors.push({
        field: "dailyLossCapMicrousd",
        code: "invalid_daily_loss_cap",
        message: "uniform_tariff requires non-negative safe integer dailyLossCapMicrousd >= 0",
      });
    }
    if (!Array.isArray(pool.uniformTariffs)) {
      errors.push({
        field: "uniformTariffs",
        code: "invalid_uniform_tariffs",
        message: "uniform_tariff requires uniformTariffs array",
      });
    } else {
      const seenTariffs = new Set<string>();
      for (let i = 0; i < pool.uniformTariffs.length; i += 1) {
        const tp = pool.uniformTariffs[i];
        const prefix = `uniformTariffs[${i}]`;
        if (tp === null || typeof tp !== "object") {
          errors.push({ field: prefix, code: "invalid_uniform_tariffs", message: "uniform tariff entry must be an object" });
          continue;
        }
        const tpErrors = validateUniformTariffPrice(tp, prefix, { requireVersion: true });
        errors.push(...tpErrors);
        if (typeof tp.model === "string" && MODEL_ID_RE.test(tp.model) && isRateOverlayProtocol(tp.protocol)) {
          const key = `${tp.model}\0${tp.protocol}`;
          if (seenTariffs.has(key)) {
            errors.push({
              field: prefix,
              code: "duplicate_uniform_tariff",
              message: `duplicate uniform tariff for (${tp.model}, ${tp.protocol})`,
            });
          } else {
            seenTariffs.add(key);
          }
        }
        if (tpErrors.length === 0) {
          normalizedTariffs.push(
            Object.freeze({
              model: tp.model,
              protocol: tp.protocol,
              tariffVersion: tp.tariffVersion,
              inputMicrousdPerMillion: normalizeZero(tp.inputMicrousdPerMillion),
              outputMicrousdPerMillion: normalizeZero(tp.outputMicrousdPerMillion),
              cacheReadMicrousdPerMillion: normalizeNullableZero(tp.cacheReadMicrousdPerMillion),
              cacheWriteMicrousdPerMillion: normalizeNullableZero(tp.cacheWriteMicrousdPerMillion),
              cacheWrite1hMicrousdPerMillion: normalizeNullableZero(tp.cacheWrite1hMicrousdPerMillion),
            }),
          );
        }
      }
    }
  } else {
    if (pool.tariffVersion !== undefined) {
      errors.push({ field: "tariffVersion", code: "invalid_tariff_version", message: "overlay cannot set tariffVersion" });
    }
    if (pool.dailyLossCapMicrousd !== undefined) {
      errors.push({ field: "dailyLossCapMicrousd", code: "invalid_daily_loss_cap", message: "overlay cannot set dailyLossCapMicrousd" });
    }
    if (pool.uniformTariffs !== undefined) {
      errors.push({ field: "uniformTariffs", code: "invalid_uniform_tariffs", message: "overlay cannot set uniformTariffs" });
    }
  }

  const normalizedRoutes: PrivateRouteOverlay[] = [];
  if (!Array.isArray(pool.routeOverlays)) {
    errors.push({ field: "routeOverlays", code: "invalid_route_overlays", message: "routeOverlays must be an array" });
  } else {
    const seenRoutes = new Set<string>();
    for (let i = 0; i < pool.routeOverlays.length; i += 1) {
      const route = pool.routeOverlays[i]!;
      const prefix = `routeOverlays[${i}]`;
      const endpointValid = typeof route?.endpointId === "string" && SAFE_ID_RE.test(route.endpointId);
      const modelValid = typeof route?.model === "string" && MODEL_ID_RE.test(route.model);
      const protocolValid = isRateOverlayProtocol(route?.protocol);

      if (!endpointValid) {
        errors.push({ field: `${prefix}.endpointId`, code: "invalid_endpoint_id", message: "invalid endpointId" });
      }
      if (!modelValid) {
        errors.push({ field: `${prefix}.model`, code: "invalid_model", message: "invalid model id" });
      }
      if (!protocolValid) {
        errors.push({
          field: `${prefix}.protocol`,
          code: "invalid_protocol",
          message: "protocol must be a text-token generation protocol (anthropic_messages, open_ai_chat, open_ai_responses, gemini)",
        });
      }

      if (endpointValid && modelValid && protocolValid) {
        const key = `${route.endpointId}\0${route.model}\0${route.protocol}`;
        if (seenRoutes.has(key)) {
          errors.push({
            field: prefix,
            code: "duplicate_route_overlay",
            message: `duplicate route overlay for (${route.endpointId}, ${route.model}, ${route.protocol})`,
          });
        } else {
          seenRoutes.add(key);
        }
      }

      if (route !== null && typeof route === "object") {
        errors.push(...validatePrivateRouteOverlayRates(route, prefix));
        normalizedRoutes.push(
          Object.freeze({
            endpointId: route.endpointId,
            model: route.model,
            protocol: route.protocol,
            inputMicrousdPerMillion: normalizeZero(route.inputMicrousdPerMillion),
            outputMicrousdPerMillion: normalizeZero(route.outputMicrousdPerMillion),
            cacheReadMicrousdPerMillion: normalizeNullableZero(route.cacheReadMicrousdPerMillion),
            cacheWriteMicrousdPerMillion: normalizeNullableZero(route.cacheWriteMicrousdPerMillion),
            cacheWrite1hMicrousdPerMillion: normalizeNullableZero(route.cacheWrite1hMicrousdPerMillion),
          }),
        );
      } else {
        errors.push({ field: prefix, code: "invalid_route_overlays", message: "route overlay must be an object" });
      }
    }
  }

  const normalizedMembers: PrivatePoolMemberWorkspace[] = [];
  if (!Array.isArray(pool.memberWorkspaces)) {
    errors.push({ field: "memberWorkspaces", code: "invalid_member_workspaces", message: "memberWorkspaces must be an array" });
  } else {
    const seenWorkspaces = new Set<string>();
    for (let i = 0; i < pool.memberWorkspaces.length; i += 1) {
      const member = pool.memberWorkspaces[i]!;
      const prefix = `memberWorkspaces[${i}]`;
      const wsValid = typeof member?.workspaceId === "string" && SAFE_ID_RE.test(member.workspaceId);
      const priorityValid = isNonNegativeSafeInteger(member?.priority);
      if (!wsValid) {
        errors.push({ field: `${prefix}.workspaceId`, code: "invalid_workspace_id", message: "invalid workspaceId" });
      }
      if (!priorityValid) {
        errors.push({ field: `${prefix}.priority`, code: "invalid_priority", message: "priority must be a non-negative safe integer" });
      }
      if (wsValid) {
        if (seenWorkspaces.has(member.workspaceId)) {
          errors.push({
            field: prefix,
            code: "duplicate_member_workspace",
            message: `duplicate member workspace ${member.workspaceId}`,
          });
        } else {
          seenWorkspaces.add(member.workspaceId);
        }
      }
      if (wsValid && priorityValid) {
        normalizedMembers.push(Object.freeze({ workspaceId: member.workspaceId, priority: normalizeZero(member.priority) }));
      }
    }
  }

  let normalizedCoverage: PrivatePoolCoverageKey[] | undefined;
  if (pool.coverage !== undefined) {
    if (!Array.isArray(pool.coverage)) {
      errors.push({ field: "coverage", code: "invalid_coverage", message: "coverage must be an array" });
    } else {
      normalizedCoverage = [];
      const seenCoverage = new Set<string>();
      for (let i = 0; i < pool.coverage.length; i += 1) {
        const key = pool.coverage[i];
        const prefix = `coverage[${i}]`;
        if (key === null || typeof key !== "object" || typeof key.model !== "string" || !MODEL_ID_RE.test(key.model) || !isRateOverlayProtocol(key.protocol)) {
          errors.push({ field: prefix, code: "invalid_coverage", message: "coverage entry must be a valid model id and a text-token generation protocol" });
          continue;
        }
        const pair = `${key.model}\0${key.protocol}`;
        if (seenCoverage.has(pair)) {
          errors.push({ field: prefix, code: "duplicate_coverage", message: `duplicate coverage for (${key.model}, ${key.protocol})` });
          continue;
        }
        seenCoverage.add(pair);
        normalizedCoverage.push(Object.freeze({ model: key.model, protocol: key.protocol }));
      }
    }
  }
  if (pool.fallbackToPublic !== undefined && pool.fallbackToPublic !== true) {
    errors.push({ field: "fallbackToPublic", code: "invalid_fallback_to_public", message: "fallbackToPublic is true or absent" });
  }
  if (pool.fallbackConfidentialOnly !== undefined && (pool.fallbackConfidentialOnly !== true || pool.fallbackToPublic !== true)) {
    errors.push({ field: "fallbackConfidentialOnly", code: "invalid_fallback_confidential_only", message: "fallbackConfidentialOnly is true beside fallbackToPublic, or absent" });
  }
  if (pool.stub !== undefined && pool.stub !== true) {
    errors.push({ field: "stub", code: "invalid_stub", message: "stub is true or absent" });
  }
  // Only lane-bridge's stub of a pool the lane cannot price carries it: paused, priced by nothing (no pricing mode, no
  // overlay, no tariff), and never a size-budget stub.
  if (
    pool.laneUnpriceable !== undefined &&
    (pool.laneUnpriceable !== true ||
      pool.status !== "paused" ||
      pool.pricingMode !== undefined ||
      !Array.isArray(pool.routeOverlays) ||
      pool.routeOverlays.length !== 0 ||
      pool.uniformTariffs !== undefined ||
      pool.stub !== undefined)
  ) {
    errors.push({ field: "laneUnpriceable", code: "invalid_lane_unpriceable", message: "laneUnpriceable is true on a paused pool with no pricing mode, overlay or tariff that is not a stub, or absent" });
  }

  if (errors.length > 0) {
    return Object.freeze({ ok: false, errors: Object.freeze(errors) });
  }

  normalizedRoutes.sort(compareRoutes);
  normalizedTariffs.sort(compareUniformTariffs);
  normalizedMembers.sort(compareMembers);
  normalizedCoverage?.sort((a, b) => compareUtf8(a.model, b.model) || compareUtf8(a.protocol, b.protocol));
  // The fields this release added, each only when set, so a pool without them keeps its bytes.
  const routingFields = {
    ...(normalizedCoverage === undefined ? {} : { coverage: Object.freeze(normalizedCoverage) }),
    ...(pool.fallbackToPublic === true ? { fallbackToPublic: true as const } : {}),
    ...(pool.fallbackConfidentialOnly === true ? { fallbackConfidentialOnly: true as const } : {}),
    ...(pool.stub === true ? { stub: true as const } : {}),
    ...(pool.laneUnpriceable === true ? { laneUnpriceable: true as const } : {}),
  };

  const normalizedPool: PrivatePoolOverlay =
    pricingMode === "uniform_tariff"
      ? Object.freeze({
          id: pool.id,
          name: pool.name.trim(),
          status: pool.status,
          feeBps: 0,
          pricingMode: "uniform_tariff",
          tariffVersion: pool.tariffVersion!,
          dailyLossCapMicrousd: normalizeZero(pool.dailyLossCapMicrousd!),
          uniformTariffs: Object.freeze(normalizedTariffs),
          routeOverlays: Object.freeze(normalizedRoutes),
          memberWorkspaces: Object.freeze(normalizedMembers),
          ...routingFields,
        })
      : Object.freeze({
          id: pool.id,
          name: pool.name.trim(),
          status: pool.status,
          feeBps: normalizeZero(pool.feeBps),
          routeOverlays: Object.freeze(normalizedRoutes),
          memberWorkspaces: Object.freeze(normalizedMembers),
          ...routingFields,
        });

  return Object.freeze({
    ok: true,
    value: normalizedPool,
  });
}

/**
 * Who asks `resolvePrivatePoolEntry`: the main gateway, a confidential lane entry, or an overlay-only caller. The
 * gateway and the lane decide alike (all model traffic in production comes through the lane entry).
 */
export const POOL_ROUTING_CALLERS = ["gateway", "lane", "overlay_only"] as const;
export type PoolRoutingCaller = (typeof POOL_ROUTING_CALLERS)[number];

/**
 * A member pool's overlay rows for the requested (model, protocol): `none` (the pool does not price it), `paused` (rows,
 * none active), `active` (at least one active row), or `unlisted`: a pool written before `coverage` with no active row
 * at all, which the rule before `coverage` read as covering every model.
 */
export const POOL_PAIR_STATES = ["none", "paused", "active", "unlisted"] as const;
export type PoolPairState = (typeof POOL_PAIR_STATES)[number];

/** The finite facts one member pool's decision reads (`decidePoolRouting`). */
export interface PoolRoutingFacts {
  readonly member: boolean;
  /** A size-budget stub (`PrivatePoolOverlay.stub`): its coverage is unknown. */
  readonly stub: boolean;
  readonly pair: PoolPairState;
  readonly poolActive: boolean;
  /** The pool's pricing fields are valid: its fee (overlay), or fee 0, tariff version and loss cap (uniform tariff). */
  readonly pricingValid: boolean;
  /** A valid uniform tariff for the pair; always true on an overlay pool. */
  readonly pairPriced: boolean;
  readonly pricingMode: PoolPricingMode;
  readonly fallbackToPublic: boolean;
  /** Its fallback may use confidential (TEE) routes alone. */
  readonly fallbackConfidentialOnly: boolean;
  readonly caller: PoolRoutingCaller;
}

/**
 * One member pool's answer for a request: `skip` (not its request), `hold` (refuses every model unless a pool covers
 * the pair; ranks after every covering pool), `private` (it serves), `refuse` (503 `private_pool_unavailable`),
 * `public_fallback` (it covers the pair, cannot serve it and allows public fallback, and the caller takes it) or
 * `confidential_fallback` (the same, on confidential routes alone).
 */
export const POOL_ROUTING_DECISIONS = ["skip", "hold", "private", "refuse", "public_fallback", "confidential_fallback"] as const;
export type PoolRoutingDecision = (typeof POOL_ROUTING_DECISIONS)[number];

/**
 * The decision for one member pool (pure and total). Corrupt pricing never routes publicly. The gateway and the lane
 * take a fallback the pool allows, on confidential routes alone when the pool asks for it; an overlay-only caller never
 * does, and refuses every uniform-tariff pool.
 */
export function decidePoolRouting(f: PoolRoutingFacts): PoolRoutingDecision {
  if (!f.member) return "skip";
  if (f.stub) return "hold";
  if (f.pair === "none") return "skip";
  if (f.pair === "unlisted") return "hold";
  if (!f.pricingValid) return "refuse";
  if (!f.poolActive || f.pair === "paused") {
    if (!f.fallbackToPublic || f.caller === "overlay_only") return "refuse";
    return f.fallbackConfidentialOnly ? "confidential_fallback" : "public_fallback";
  }
  if (!f.pairPriced) return "refuse";
  if (f.caller === "overlay_only" && f.pricingMode === "uniform_tariff") return "refuse";
  return "private";
}

interface MatchedPoolEntry {
  readonly pool: PrivatePoolOverlay;
  readonly priority: number;
  readonly matchingRoutes: readonly PrivateRouteOverlay[];
  readonly matchingTariff: UniformTariffPrice | null;
}

function compareMatchedPools(a: MatchedPoolEntry, b: MatchedPoolEntry): number {
  return a.priority - b.priority || compareUtf8(a.pool.id, b.pool.id);
}

function failClosedEntryResolution(pool: PrivatePoolOverlay): PrivatePoolEntryResolution {
  const status: PrivatePoolStatus = pool.status === "active" ? "active" : "paused";
  if (pool.pricingMode === "uniform_tariff") {
    return Object.freeze({
      kind: "uniform_tariff",
      poolId: pool.id,
      status,
      tariffVersion: isPositiveSafeInteger(pool.tariffVersion) ? pool.tariffVersion : null,
      dailyLossCapMicrousd: isNonNegativeSafeInteger(pool.dailyLossCapMicrousd) ? normalizeZero(pool.dailyLossCapMicrousd) : null,
      tariff: null,
      routeOverlays: Object.freeze([]),
    });
  }
  return Object.freeze({
    kind: "overlay",
    poolId: pool.id,
    feeBps: pool.feeBps,
    status,
    routeOverlays: Object.freeze([]),
  });
}

/** The pair's state in a member pool (`PoolPairState`), from its active rows and, when the pool lists it, its coverage. */
function pairStateOf(entry: MatchedPoolEntry, model: string, protocol: Protocol): PoolPairState {
  if (entry.matchingRoutes.length > 0) return "active";
  const coverage = entry.pool.coverage;
  if (Array.isArray(coverage)) return coverage.some((key) => key.model === model && key.protocol === protocol) ? "paused" : "none";
  // A pool written before `coverage`: the rule before it. A uniform tariff for the pair claimed it; a pool with no
  // active overlay claimed every model.
  if (entry.matchingTariff !== null) return "paused";
  return entry.pool.routeOverlays.length === 0 ? "unlisted" : "none";
}

/** The facts `decidePoolRouting` reads for one member pool. */
function poolRoutingFactsOf(entry: MatchedPoolEntry, model: string, protocol: Protocol, caller: PoolRoutingCaller, fallbackTaken: boolean): PoolRoutingFacts {
  const pool = entry.pool;
  const uniform = pool.pricingMode === "uniform_tariff";
  const pricingValid = uniform
    ? pool.feeBps === 0 && isPositiveSafeInteger(pool.tariffVersion) && isNonNegativeSafeInteger(pool.dailyLossCapMicrousd)
    : isValidFeeBps(pool.feeBps);
  const tariff = entry.matchingTariff;
  const pairPriced = !uniform || (tariff !== null && validateUniformTariffPrice(tariff, "tariff", { requireVersion: true }).length === 0);
  return {
    member: true,
    stub: pool.stub === true,
    pair: pairStateOf(entry, model, protocol),
    poolActive: pool.status === "active",
    pricingValid,
    pairPriced,
    pricingMode: uniform ? "uniform_tariff" : "overlay",
    fallbackToPublic: fallbackTaken && pool.fallbackToPublic === true,
    fallbackConfidentialOnly: pool.fallbackConfidentialOnly === true,
    caller,
  };
}

/** Options of `resolvePrivatePoolEntry`. */
export interface PrivatePoolResolveOptions {
  /**
   * Whether a covered request the pool cannot serve may go public when the pool allows it (`fallbackToPublic`). The
   * gateway passes true, on the main entry and on a lane entry alike (design note item 8). Default false.
   */
  readonly allowPublicFallback?: boolean;
}

/**
 * Full pool entry resolution supporting both `"overlay"` and `"uniform_tariff"` pools. Each member pool is decided by
 * `decidePoolRouting`, by priority: the first pool that covers the pair decides it; a pool that does not cover it is
 * skipped; with none, a stub or a pool written before `coverage` with no active overlay refuses (fail closed,
 * `routeOverlays: []`, `tariff: null`), and otherwise the request is public.
 */
export function resolvePrivatePoolEntry(
  pools: readonly PrivatePoolOverlay[],
  workspaceId: string,
  model: string,
  protocol: Protocol,
  options: PrivatePoolResolveOptions = {},
): PrivatePoolEntryResolution {
  return resolveEntryAs(pools, workspaceId, model, protocol, "gateway", options.allowPublicFallback === true);
}

function resolveEntryAs(
  pools: readonly PrivatePoolOverlay[],
  workspaceId: string,
  model: string,
  protocol: Protocol,
  caller: PoolRoutingCaller,
  fallbackTaken: boolean,
): PrivatePoolEntryResolution {
  if (workspaceId === "" || model === "" || !isRateOverlayProtocol(protocol)) {
    return Object.freeze({ kind: "public" });
  }

  const memberPools: MatchedPoolEntry[] = [];
  for (const pool of pools) {
    let bestPriority: number | null = null;
    for (const member of pool.memberWorkspaces) {
      if (member.workspaceId !== workspaceId) continue;
      if (!isNonNegativeSafeInteger(member.priority)) {
        bestPriority = -1;
        break;
      }
      if (bestPriority === null || member.priority < bestPriority) {
        bestPriority = member.priority;
      }
    }
    if (bestPriority === null) continue;
    const matchingRoutes = pool.routeOverlays.filter((route) => route.model === model && route.protocol === protocol);
    matchingRoutes.sort(compareRoutes);
    const matchingTariff =
      pool.pricingMode === "uniform_tariff" && Array.isArray(pool.uniformTariffs)
        ? (pool.uniformTariffs.find((t) => t.model === model && t.protocol === protocol) ?? null)
        : null;
    memberPools.push({ pool, priority: bestPriority, matchingRoutes, matchingTariff });
  }

  if (memberPools.length === 0) {
    return Object.freeze({ kind: "public" });
  }

  memberPools.sort(compareMatchedPools);

  const corruptedPriority = memberPools.find((entry) => entry.priority < 0);
  if (corruptedPriority !== undefined) {
    return failClosedEntryResolution(corruptedPriority.pool);
  }

  const invalidMode = memberPools.find(
    (entry) =>
      entry.pool.pricingMode !== undefined && !(POOL_PRICING_MODES as readonly string[]).includes(entry.pool.pricingMode),
  );
  if (invalidMode !== undefined) {
    return Object.freeze({
      kind: "overlay",
      poolId: invalidMode.pool.id,
      feeBps: invalidMode.pool.feeBps,
      status: "paused",
      routeOverlays: Object.freeze([]),
    });
  }

  let held: MatchedPoolEntry | undefined;
  for (const entry of memberPools) {
    const decision = decidePoolRouting(poolRoutingFactsOf(entry, model, protocol, caller, fallbackTaken));
    if (decision === "skip") continue;
    if (decision === "hold") {
      held ??= entry;
      continue;
    }
    if (decision === "refuse") return failClosedEntryResolution(entry.pool);
    if (decision === "public_fallback" || decision === "confidential_fallback") {
      return Object.freeze({
        kind: "public_fallback",
        poolId: entry.pool.id,
        // A lane's stub of a pool it cannot price reads apart from a buyer's pause (`laneUnpriceable`).
        reason: entry.pool.laneUnpriceable === true ? "pool_lane_unpriceable" : "pool_paused",
        routes: decision === "confidential_fallback" ? "confidential" : "any",
      });
    }
    return servingEntryResolution(entry, caller, fallbackTaken);
  }
  return held === undefined ? Object.freeze({ kind: "public" }) : failClosedEntryResolution(held.pool);
}

/** The private result of a pool `decidePoolRouting` let serve the pair. */
function servingEntryResolution(entry: MatchedPoolEntry, caller: PoolRoutingCaller, fallbackTaken: boolean): PrivatePoolEntryResolution {
  const pool = entry.pool;
  const fallback: { readonly publicFallback?: PrivatePoolFallbackRoutes } =
    fallbackTaken && caller !== "overlay_only" && pool.fallbackToPublic === true ? { publicFallback: pool.fallbackConfidentialOnly === true ? "confidential" : "any" } : {};
  if (pool.pricingMode === "uniform_tariff") {
    const tariff = entry.matchingTariff!;
    return Object.freeze({
      kind: "uniform_tariff",
      poolId: pool.id,
      status: "active",
      tariffVersion: tariff.tariffVersion,
      dailyLossCapMicrousd: normalizeZero(pool.dailyLossCapMicrousd!),
      tariff,
      routeOverlays: Object.freeze(entry.matchingRoutes),
      ...fallback,
    });
  }
  return Object.freeze({
    kind: "overlay",
    poolId: pool.id,
    feeBps: pool.feeBps,
    status: "active",
    routeOverlays: Object.freeze(entry.matchingRoutes),
    ...fallback,
  });
}

/**
 * Resolves whether a request for `(workspaceId, model, protocol)` routes through the public pool
 * or a single matched private rate overlay pool.
 *
 * Overlay-only callers never take a public fallback and fail closed (`kind: "overlay"`, `status: "paused"`,
 * `routeOverlays: []`) whenever a `"uniform_tariff"` pool matches, never falling through to public routing.
 */
export function resolvePrivatePoolForRequest(
  pools: readonly PrivatePoolOverlay[],
  workspaceId: string,
  model: string,
  protocol: Protocol,
): PrivatePoolResolution {
  const entry = resolveEntryAs(pools, workspaceId, model, protocol, "overlay_only", false);
  if (entry.kind === "uniform_tariff" || entry.kind === "public_fallback") {
    return Object.freeze({
      kind: "overlay",
      poolId: entry.poolId,
      feeBps: 0,
      status: "paused",
      routeOverlays: Object.freeze([]),
    });
  }
  return entry;
}

/**
 * Produces the canonical supplier-blind JCS-ready payload for a private overlay `price_version`.
 *
 * Includes ONLY `schema`, `pool_id`, `model`, `protocol`, and effective customer token rates
 * (with cache fallbacks resolved). Carries zero `offer_id`, `offer_version`, `endpoint_id`,
 * `supplier_workspace_id`, or supplier base rates.
 */
export function privateOverlayPriceVersionInput(
  poolId: string,
  model: string,
  protocol: Protocol,
  customerRates: PrivateOverlayCustomerRates,
): PrivateOverlayPriceVersionPayload {
  if (typeof poolId !== "string" || !SAFE_ID_RE.test(poolId)) {
    throw new RangeError(`poolId must be a valid pool id, got ${JSON.stringify(poolId)}`);
  }
  if (typeof model !== "string" || !MODEL_ID_RE.test(model)) {
    throw new RangeError(`model must be a valid model id, got ${JSON.stringify(model)}`);
  }
  if (!isRateOverlayProtocol(protocol)) {
    throw new RangeError(`protocol must be a text-token generation Protocol, got ${JSON.stringify(protocol)}`);
  }

  const input = toRateBigInt(customerRates.inputMicrousdPerMillion, "inputMicrousdPerMillion", MAX_PRIVATE_POOL_CUSTOMER_RATE_BIGINT);
  const output = toRateBigInt(customerRates.outputMicrousdPerMillion, "outputMicrousdPerMillion", MAX_PRIVATE_POOL_CUSTOMER_RATE_BIGINT);
  const cacheRead =
    customerRates.cacheReadMicrousdPerMillion === undefined || customerRates.cacheReadMicrousdPerMillion === null
      ? input
      : toRateBigInt(customerRates.cacheReadMicrousdPerMillion, "cacheReadMicrousdPerMillion", MAX_PRIVATE_POOL_CUSTOMER_RATE_BIGINT);
  const cacheWrite =
    customerRates.cacheWriteMicrousdPerMillion === undefined || customerRates.cacheWriteMicrousdPerMillion === null
      ? input
      : toRateBigInt(customerRates.cacheWriteMicrousdPerMillion, "cacheWriteMicrousdPerMillion", MAX_PRIVATE_POOL_CUSTOMER_RATE_BIGINT);
  const cacheWrite1h =
    customerRates.cacheWrite1hMicrousdPerMillion === undefined || customerRates.cacheWrite1hMicrousdPerMillion === null
      ? cacheWrite
      : toRateBigInt(customerRates.cacheWrite1hMicrousdPerMillion, "cacheWrite1hMicrousdPerMillion", MAX_PRIVATE_POOL_CUSTOMER_RATE_BIGINT);

  return Object.freeze({
    schema: PRIVATE_OVERLAY_PRICE_VERSION_SCHEMA,
    pool_id: poolId,
    model,
    protocol,
    input_microusd_per_million: input,
    output_microusd_per_million: output,
    cache_read_microusd_per_million: cacheRead,
    cache_write_microusd_per_million: cacheWrite,
    cache_write_1h_microusd_per_million: cacheWrite1h,
  });
}

/**
 * Serializes `privateOverlayPriceVersionInput(...)` as deterministic canonical JSON (keys sorted
 * in UTF-8 / JCS order, exact integer tokens via `@gray/json` `toJsonString`).
 */
export function privateOverlayPriceVersionCanonicalJson(
  poolId: string,
  model: string,
  protocol: Protocol,
  customerRates: PrivateOverlayCustomerRates,
): string {
  const payload = privateOverlayPriceVersionInput(poolId, model, protocol, customerRates);
  return toJsonString(payload as unknown as SerdeObject);
}

/**
 * Computes the 64-character lowercase SHA-256 hex `price_version` digest of the supplier-blind
 * canonical private overlay payload.
 */
export async function privateOverlayPriceVersion(
  poolId: string,
  model: string,
  protocol: Protocol,
  customerRates: PrivateOverlayCustomerRates,
): Promise<string> {
  const canonical = privateOverlayPriceVersionCanonicalJson(poolId, model, protocol, customerRates);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", ENCODER.encode(canonical)));
  let hex = "";
  for (const byte of digest) {
    hex += byte.toString(16).padStart(2, "0");
  }
  return hex;
}
