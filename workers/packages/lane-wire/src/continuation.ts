import { z } from "zod";
import { BridgeWireError, fromZod } from "./error.ts";
import { asBigint, asNumber, uintSchema } from "./ints.ts";

/**
 * `continuation.pin` and `continuation.bind`: which route issued a Responses reply, shared by every lane VM that
 * admits requests (the entry's replicas; a relay stack VM that serves customers directly).
 *
 * A Responses request that continues an earlier response (`previous_response_id`, `conversation`, or
 * `input[].type = "item_reference"`) is delivered to the software that answered that response: a relay's own software
 * in its VM, or a provider's API on an endpoint route. Gray keeps no plaintext conversation. It records where a reply
 * came from so that the follow-up goes back there and nowhere else, whichever replica receives it, and optionally holds
 * opaque ciphertext sealed inside the entry TEE for zero-retention continuation (`sealed`, with a shorter expiry). One
 * pin row per reference: the reference's hash, the endpoint that served the reply, the model, and when it was made
 * (`@gray/continuation` `ContinuationStore`). The lane hashes each id inside its VM (`@gray/continuation`
 * `hashedReference`, SHA-256 over a domain line, the workspace, the kind and the id), so the bridge and the store hold
 * `sha256:<hex>`.
 *
 * `continuation.bind` is called once a reply's `response` object is read, `continuation.pin` before a follow-up is
 * routed. The bridge keeps the rows in objects of its own, one per workspace and bucket (`LaneContinuationDO`), and
 * resolves a pin as the API Worker's gateway does (`@gray/continuation` `pinReferences`).
 *
 * The answers of a pin: `pinned` with the endpoint every reference is bound to (and any live `sealed` entries for
 * zero-retention continuation); `missing` when one is not bound (never bound, expired after the store's 30 days, or
 * another workspace's); `conflict` when two references are bound to different endpoints; `unavailable` when a store
 * gave no answer in time. The lane maps them to the API Worker's errors (`continuation_not_found`,
 * `continuation_endpoint_conflict`, `continuation_lookup_unavailable`).
 *
 * The target is `continuation/<workspace id>`, so a signature over one workspace's call never verifies as another's.
 * A relay stack VM whose relay takes Gray's entries only (`backend`) may call neither: its entry pins and binds.
 */

/** The prefix of the target a call signs: `continuation/<workspace id>`. */
export const CONTINUATION_TARGET_PREFIX = "continuation/";
/** A workspace or endpoint id, as the account and endpoint documents spell it. */
export const CONTINUATION_ID_PATTERN = /^[A-Za-z0-9_.:-]{1,128}$/;
/** A hashed reference, as `@gray/continuation` `hashedReference` writes it (the gateway's tests hold the two equal). */
export const CONTINUATION_REFERENCE_PATTERN = /^sha256:[0-9a-f]{64}$/;
/** The most hashed references one `continuation.pin` or `continuation.bind` document may carry (`previous_response_id` + `conversation` + up to 256 `item_reference`s). */
export const CONTINUATION_MAX_REFERENCES = 258;
/** The longest model a binding stores (`@gray/continuation` MAX_MODEL_BYTES bounds it in bytes; this bounds the wire's string). */
export const CONTINUATION_MODEL_MAX_LENGTH = 256;
/** The longest encrypted zero-retention state blob a single reference may carry (matches `@gray/continuation` MAX_SEALED_STATE_BYTES). */
export const CONTINUATION_STATE_MAX_LENGTH = 700_000;
/** Maximum total sealed-state UTF-8 bytes returned by a single `continuation.pin` answer (safely below `BRIDGE_RESPONSE_MAX_BYTES`). */
export const CONTINUATION_PIN_MAX_SEALED_BYTES = 6 * 1024 * 1024;
/** The longest TTL in milliseconds for encrypted zero-retention continuation state (2 hours). */
export const CONTINUATION_STATE_MAX_TTL_MS = 2 * 3600 * 1000;
/** Request body limit for `continuation.bind` carrying sealed zero-retention state (2 MiB). */
export const CONTINUATION_BIND_MAX_BYTES = 2 * 1024 * 1024;
/** Maximum wire `timeout_ms` a lane entry may request for `continuation.pin` (matches `CONTINUATION_CALL_TIMEOUT_MS` max). */
export const CONTINUATION_PIN_MAX_TIMEOUT_MS = 6_000;

const UTF8 = new TextEncoder();

const id = z.string().regex(CONTINUATION_ID_PATTERN, "an id is 1-128 characters of [A-Za-z0-9_.:-]");
const referenceKind = z.enum(["response", "conversation", "item"]);
const hashedReferenceSchema = z.string().regex(CONTINUATION_REFERENCE_PATTERN, "a hashed reference is sha256: and 64 lower hex");
const sealedStateSchema = z
  .string()
  .min(1)
  .max(CONTINUATION_STATE_MAX_LENGTH)
  .refine((value) => value.isWellFormed() && UTF8.encode(value).byteLength <= CONTINUATION_STATE_MAX_LENGTH, `a well-formed string of at most ${CONTINUATION_STATE_MAX_LENGTH} UTF-8 bytes`);
const reference = z.object({ kind: referenceKind, reference: hashedReferenceSchema }).strict();
const bindReference = z.object({ kind: referenceKind, reference: hashedReferenceSchema, sealed: sealedStateSchema.optional() }).strict();
const sealedHitSchema = z
  .object({
    kind: referenceKind,
    reference: hashedReferenceSchema,
    sealed: sealedStateSchema,
    state_expires_at_ms: uintSchema.optional(),
  })
  .strict();
const references = z.array(reference).min(1).max(CONTINUATION_MAX_REFERENCES);
const bindReferences = z.array(bindReference).min(1).max(CONTINUATION_MAX_REFERENCES);
const model = z
  .string()
  .min(1)
  .max(CONTINUATION_MODEL_MAX_LENGTH)
  .refine((value) => value.isWellFormed(), "a string of Unicode scalar values");
const stateTtlMsSchema = uintSchema.min(1n, "state_ttl_ms must be positive").max(BigInt(CONTINUATION_STATE_MAX_TTL_MS), `state_ttl_ms is at most ${CONTINUATION_STATE_MAX_TTL_MS}`);
const pinTimeoutMsSchema = uintSchema.min(1n, "timeout_ms must be positive").max(BigInt(CONTINUATION_PIN_MAX_TIMEOUT_MS), `timeout_ms is at most ${CONTINUATION_PIN_MAX_TIMEOUT_MS}`);

export const continuationPinRequestSchema = z
  .object({
    workspace_id: id,
    references,
    /** Opt-in flag sent by Z24+ entries so the bridge includes `state_expires_at_ms` without breaking older Z23 strict readers. */
    include_state_expiry: z.literal(true).optional(),
    /** Opt-in flag sent by Z24+ entries so the bridge includes `parent_tokens` and `has_media` without breaking older Z23 strict readers. */
    include_parent_bounds: z.literal(true).optional(),
    /** Opt-in flag sent by Z24+ entries so the bridge includes `parent_model` without breaking older strict readers (Z23 / PR #1474). */
    include_parent_model: z.literal(true).optional(),
    /** Opt-in flag (A-28) so the bridge includes `context_floor` without breaking older strict readers. */
    include_context_floor: z.literal(true).optional(),
    /** Opt-in bridge budget in ms sent by Z24+ entries (outer wait minus answer margin); absent on older Z23 entries. */
    timeout_ms: pinTimeoutMsSchema.optional(),
  })
  .strict();
export type ContinuationPinRequestDto = z.infer<typeof continuationPinRequestSchema>;

export const continuationPinAnswerSchema = z.union([
  z
    .object({
      outcome: z.literal("pinned"),
      endpoint_id: id,
      sealed: z.array(sealedHitSchema).max(CONTINUATION_MAX_REFERENCES).optional(),
      parent_tokens: uintSchema.optional(),
      has_media: z.boolean().optional(),
      parent_model: model.optional(),
      context_floor: uintSchema.optional(),
    })
    .strict(),
  z.object({ outcome: z.enum(["missing", "conflict", "unavailable", "too_large"]) }).strict(),
]);
export type ContinuationPinAnswerDto = z.infer<typeof continuationPinAnswerSchema>;

export const continuationBindRequestSchema = z
  .object({
    workspace_id: id,
    endpoint_id: id,
    model,
    references: bindReferences,
    state_ttl_ms: stateTtlMsSchema.optional(),
    parent_tokens: uintSchema.optional(),
    has_media: z.boolean().optional(),
    /** Hidden-context lower bound (A-28); an older bridge refuses it and the entry binds again without it. */
    context_floor: uintSchema.optional(),
    /** Opt-in to receive `conflicts` count on the bind answer; omitted by older entries with strict answer schemas. */
    include_conflicts: z.literal(true).optional(),
  })
  .strict();
export type ContinuationBindRequestDto = z.infer<typeof continuationBindRequestSchema>;

export const continuationBindAnswerSchema = z.object({ bound: uintSchema, failed: uintSchema, conflicts: uintSchema.optional() }).strict();
export type ContinuationBindAnswerDto = z.infer<typeof continuationBindAnswerSchema>;

/** One reference kind (`@gray/continuation`'s `ReferenceKind`). */
export type ContinuationReferenceKind = "response" | "conversation" | "item";

/** One hashed reference, as `@gray/continuation`'s `Reference`. */
export interface ContinuationReference {
  readonly kind: ContinuationReferenceKind;
  readonly reference: string;
}

/** One hashed reference to bind, optionally carrying encrypted zero-retention state. */
export interface ContinuationBindReference extends ContinuationReference {
  readonly sealed?: string;
}

/** One live encrypted zero-retention continuation state returned by `continuation.pin`. */
export interface ContinuationSealedHit {
  readonly kind: ContinuationReferenceKind;
  readonly reference: string;
  readonly sealed: string;
  readonly stateExpiresAt?: number;
}

/** What a pin found, as the lane and the bridge hold it. */
export type ContinuationPin =
  | {
      readonly outcome: "pinned";
      readonly endpointId: string;
      readonly sealed?: readonly ContinuationSealedHit[];
      readonly parentModel?: string;
      readonly parentTokens?: number;
      readonly hasMedia?: boolean;
      readonly contextFloor?: number;
    }
  | { readonly outcome: "missing" | "conflict" | "unavailable" | "too_large" };

function checked<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw fromZod("invalid_document", parsed.error);
  return parsed.data;
}

/** `continuation/<workspace id>`, the target a call for `workspaceId` signs. */
export function continuationTarget(workspaceId: string): string {
  if (!CONTINUATION_ID_PATTERN.test(workspaceId)) throw new BridgeWireError("invalid_target", null, "a workspace id is 1-128 characters of [A-Za-z0-9_.:-]");
  return `${CONTINUATION_TARGET_PREFIX}${workspaceId}`;
}

export function continuationPinRequestDtoOf(input: {
  readonly workspaceId: string;
  readonly references: readonly ContinuationReference[];
  readonly includeStateExpiry?: boolean;
  readonly includeParentBounds?: boolean;
  readonly includeParentModel?: boolean;
  readonly includeContextFloor?: boolean;
  readonly timeoutMs?: number;
}): ContinuationPinRequestDto {
  return checked(continuationPinRequestSchema, {
    workspace_id: input.workspaceId,
    references: input.references.map((ref) => ({ kind: ref.kind, reference: ref.reference })),
    ...(input.includeStateExpiry === true ? { include_state_expiry: true as const } : {}),
    ...(input.includeParentBounds === true ? { include_parent_bounds: true as const } : {}),
    ...(input.includeParentModel === true ? { include_parent_model: true as const } : {}),
    ...(input.includeContextFloor === true ? { include_context_floor: true as const } : {}),
    ...(input.timeoutMs === undefined ? {} : { timeout_ms: asBigint(input.timeoutMs, "timeout_ms") }),
  });
}

export function continuationPinAnswerDtoOf(pin: ContinuationPin): ContinuationPinAnswerDto {
  if (pin.outcome !== "pinned") return checked(continuationPinAnswerSchema, { outcome: pin.outcome });
  return checked(continuationPinAnswerSchema, {
    outcome: "pinned",
    endpoint_id: pin.endpointId,
    ...(pin.sealed === undefined || pin.sealed.length === 0
      ? {}
      : {
          sealed: pin.sealed.map((entry) => ({
            kind: entry.kind,
            reference: entry.reference,
            sealed: entry.sealed,
            ...(entry.stateExpiresAt === undefined ? {} : { state_expires_at_ms: asBigint(entry.stateExpiresAt, "state_expires_at_ms") }),
          })),
        }),
    ...(pin.parentTokens === undefined ? {} : { parent_tokens: asBigint(pin.parentTokens, "parent_tokens") }),
    ...(pin.hasMedia === undefined ? {} : { has_media: pin.hasMedia }),
    ...(pin.parentModel === undefined ? {} : { parent_model: pin.parentModel }),
    ...(pin.contextFloor === undefined ? {} : { context_floor: asBigint(pin.contextFloor, "context_floor") }),
  });
}

export function continuationPinOf(dto: ContinuationPinAnswerDto): ContinuationPin {
  if (dto.outcome !== "pinned") return { outcome: dto.outcome };
  return {
    outcome: "pinned",
    endpointId: dto.endpoint_id,
    ...(dto.sealed === undefined || dto.sealed.length === 0
      ? {}
      : {
          sealed: dto.sealed.map((entry) => ({
            kind: entry.kind,
            reference: entry.reference,
            sealed: entry.sealed,
            ...(entry.state_expires_at_ms === undefined ? {} : { stateExpiresAt: asNumber(entry.state_expires_at_ms, "state_expires_at_ms") }),
          })),
        }),
    ...(dto.parent_model === undefined ? {} : { parentModel: dto.parent_model }),
    ...(dto.parent_tokens === undefined ? {} : { parentTokens: asNumber(dto.parent_tokens, "parent_tokens") }),
    ...(dto.has_media === undefined ? {} : { hasMedia: dto.has_media }),
    ...(dto.context_floor === undefined ? {} : { contextFloor: asNumber(dto.context_floor, "context_floor") }),
  };
}

export function continuationBindRequestDtoOf(input: {
  readonly workspaceId: string;
  readonly endpointId: string;
  readonly model: string;
  readonly references: readonly ContinuationBindReference[];
  readonly stateTtlMs?: number;
  readonly parentTokens?: number;
  readonly hasMedia?: boolean;
  readonly contextFloor?: number;
  readonly includeConflicts?: boolean;
}): ContinuationBindRequestDto {
  return checked(continuationBindRequestSchema, {
    workspace_id: input.workspaceId,
    endpoint_id: input.endpointId,
    model: input.model,
    references: input.references.map((ref) => ({
      kind: ref.kind,
      reference: ref.reference,
      ...(ref.sealed === undefined ? {} : { sealed: ref.sealed }),
    })),
    ...(input.stateTtlMs === undefined ? {} : { state_ttl_ms: asBigint(input.stateTtlMs, "state_ttl_ms") }),
    ...(input.parentTokens === undefined ? {} : { parent_tokens: asBigint(input.parentTokens, "parent_tokens") }),
    ...(input.hasMedia === undefined ? {} : { has_media: input.hasMedia }),
    ...(input.contextFloor === undefined ? {} : { context_floor: asBigint(input.contextFloor, "context_floor") }),
    ...(input.includeConflicts === true ? { include_conflicts: true as const } : {}),
  });
}

export function continuationBindAnswerDtoOf(result: { readonly bound: number; readonly failed: number; readonly conflicts?: number }): ContinuationBindAnswerDto {
  return {
    bound: asBigint(result.bound, "bound"),
    failed: asBigint(result.failed, "failed"),
    ...(result.conflicts !== undefined && result.conflicts > 0 ? { conflicts: asBigint(result.conflicts, "conflicts") } : {}),
  };
}

export function continuationBoundOf(dto: ContinuationBindAnswerDto): { readonly bound: number; readonly failed: number; readonly conflicts?: number } {
  const conflicts = dto.conflicts === undefined ? undefined : asNumber(dto.conflicts, "conflicts");
  return {
    bound: asNumber(dto.bound, "bound"),
    failed: asNumber(dto.failed, "failed"),
    ...(conflicts !== undefined && conflicts > 0 ? { conflicts } : {}),
  };
}
