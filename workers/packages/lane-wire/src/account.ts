import {
  ID_PATTERN,
  MAX_SHARD_COUNT,
  REGIONS,
  TOKEN_VERSION,
  type AdmitInput,
  type AdmitRefusal,
  type AdmitResult,
  type CountInput,
  type CountResult,
  type HoldToken,
  type PriorEnd,
  type RaiseInput,
  type RaiseResult,
  type Region,
  type ReleaseInput,
  type ReleaseResult,
  type ScalarRecord,
  type SettleCode,
  type SettleInput,
  type SettleResult,
  type ShardAddress,
} from "@gray/account";
import { z } from "zod";
import { laneReleaseDetailOf, laneReleaseDetailSchema, laneSettleMetaOf, laneSettleMetaSchema, releaseDetailValueOf, settleMetaValueOf } from "./allow.ts";
import { BridgeWireError } from "./error.ts";
import { asBigint, asNumber, MAX_SAFE_INTEGER, uintSchema } from "./ints.ts";

/**
 * The account ops' wire documents (`admit|count|raise|settle|release`, design v2 section D; the exact types of
 * `@gray/account` `protocol.ts` and `token.ts`, converted here).
 *
 * Every integer is a `bigint` on the wire (ints.ts); every name is the snake_case form of the DO
 * field, so the two sides cannot confuse a wire field with a local one. The documents are `strict`:
 * an unknown field is a schema failure, not something a later version may silently ignore.
 *
 * The two records the lane restricts are restricted here, not only in the gateway: `settle.meta`
 * and `release.detail` are the closed allow-lists of allow.ts (M13), so a CVM that sent `why` or
 * `client` would be refused by the bridge rather than leak it into the ledger.
 */

const id = z.string().regex(ID_PATTERN, "an id is 1-128 characters of [A-Za-z0-9_.:-]");
/** One fixed word (a bucket, a reason): lower case, never free text or a model id (which has a `/`). */
const word = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/, "one lower-case word");
const text = (max: number) => z.string().min(1).max(max).refine((value) => value.isWellFormed(), "a string of Unicode scalar values");
const message = text(2048);
const hex32 = z.string().regex(/^[0-9a-f]{64}$/, "32 bytes as lowercase hex");

/** A region, from `@gray/account`'s list (`@gray/config` LOCATION_HINTS). */
export const regionSchema = z.enum(REGIONS as unknown as [string, ...string[]]);
export type RegionName = z.infer<typeof regionSchema>;

/** The four outcomes of an account hold, as `PriorEnd` and the projection name them. */
export const accountOutcomeSchema = z.enum(["charged", "free", "released"]);

/** A shard address: the parts of `ShardAddress`, with the index bounded by `MAX_SHARD_COUNT`. */
export const shardAddressSchema = z
  .object({
    workspace: id,
    region: regionSchema,
    index: uintSchema.refine((value) => value < BigInt(MAX_SHARD_COUNT), `an index is below ${MAX_SHARD_COUNT}`),
  })
  .strict();

export type ShardAddressDto = z.infer<typeof shardAddressSchema>;

/** A scalar record (`ScalarRecord`): bounded field names, scalar values, at most `MAX_RECORD_FIELDS`. */
export const scalarRecordSchema = z
  .record(
    z.string().regex(ID_PATTERN),
    z.union([z.string(), z.number().finite(), z.boolean(), z.null()]),
  )
  .refine((value) => Object.keys(value).length <= 32, "a scalar record has at most 32 fields");

/** A hold token: `HoldClaims` plus `kid` and `sig`, exactly as the shard signs and the gateway keeps it. */
export const holdTokenSchema = z
  .object({
    // The token's version is an integer like every other on the wire, so the schema's literal is a bigint.
    v: z.literal(BigInt(TOKEN_VERSION)),
    shard: shardAddressSchema,
    epoch: uintSchema,
    seq: uintSchema,
    request_key: id,
    client_key: z.boolean(),
    attempt: uintSchema,
    key_id: id.nullable(),
    key_period: uintSchema.nullable(),
    bound: uintSchema,
    held: uintSchema,
    request_at: uintSchema,
    issued_at: uintSchema,
    expires_at: uintSchema,
    kid: id,
    sig: z.string().regex(/^[A-Za-z0-9_-]{1,128}$/, "base64url"),
    // The token's optional signed claims (@gray/account token.ts HoldClaims), present only when the shard bound them:
    // a token loses none of what its signature covers on its way through the lane and back (a dropped claim fails
    // the signature at settle). Absent on every token that has none, which then reads byte for byte as before.
    settlement_mode: id.optional(),
    private_pool_id: id.optional(),
    clearing_version: uintSchema.optional(),
    reserved_worst_case_loss: uintSchema.optional(),
    key_tail: uintSchema.optional(),
    commitment_id: id.optional(),
    commit_share: uintSchema.optional(),
  })
  .strict()
  .refine((token) => token.held <= token.bound, { message: "held is at most bound", path: ["held"] })
  .refine((token) => token.key_id !== null || token.key_period === null, { message: "a key period comes with a key id", path: ["key_period"] });

export type HoldTokenDto = z.infer<typeof holdTokenSchema>;

/** `AdmitInput`: the shard the call is for, the request, the hold to take. */
export const admitInputSchema = z
  .object({
    shard: shardAddressSchema,
    request_key: id,
    client_key: z.boolean(),
    home: regionSchema,
    flow: id,
    attempt: uintSchema,
    request_at: uintSchema,
    wait_ms: uintSchema.refine((value) => value >= 1n, "the shard waits at least 1 ms"),
    key_id: id.nullable(),
    bound: uintSchema,
    expected_cost: uintSchema.nullable(),
    min_version: uintSchema,
    lifetime_ms: uintSchema.nullable(),
    /**
     * `AdmitInput.countsRate`, sent only when false (a later admission of a request its key's minute already
     * counted): absent is true, so a bridge of the build before it reads every first admission (r31).
     */
    counts_rate: z.literal(false).optional(),
    /**
     * The private pool the request is served in (`AdmitInput.privatePoolId`), sent only for a request a pool serves: the
     * shard draws that pool's held term commitment before the spend allowance (`commitmentFor`). The lane serves
     * rate-overlay pools only (console `relayPoolPricingProblem`), so the member is the pool and nothing else: the
     * bridge binds the pool's settlement mode before it calls the shard, and no lane document can name another kind of
     * pool's claims. Absent: no pool, the admit as before, so a bridge of the build before reads every other admit. An
     * entry sends it only to a bridge that said it reads it (`LANE_BRIDGE_READS_ADMIT_POOL_HEADER`).
     */
    private_pool_id: id.optional(),
    /**
     * The group of models the request counts in beside the workspace's total (`AdmitInput.bucket`): one word, never the
     * model. A word this build does not know is read as none (@gray/config `admittedBucket`), so a bucket may be added
     * without a new header. Absent: only the total. An entry sends it only to a bridge that said it reads it
     * (`LANE_BRIDGE_READS_LIMIT_BUCKET_HEADER`).
     */
    bucket: word.optional(),
  })
  .strict()
  .refine((value) => value.expected_cost === null || value.expected_cost <= value.bound, { message: "expected_cost is at most bound", path: ["expected_cost"] });

export type AdmitInputDto = z.infer<typeof admitInputSchema>;

/**
 * The answer header a bridge that reads `account.admit`'s `private_pool_id` sets on every answer, with the value `1`.
 * The documents are strict, so a bridge of a build before refuses an admit that carries the member (400): an entry
 * sends it only while the last bridge answer it read said so (gateway `lane/remote/account.ts` `BridgeAdmitReads`). The
 * header is in no document, so an entry of a build before reads nothing new.
 */
export const LANE_BRIDGE_READS_ADMIT_POOL_HEADER = "x-gray-bridge-reads-admit-pool";

/**
 * The request header an entry sets on every `account.admit` it sends, with the value `1`: it reads a `key_limit` refusal's
 * `held`. A bridge puts `held` on such a refusal only for an admit that carries the header (`admitResultDtoOf`), so an
 * entry of a build before, whose strict schema would refuse the member, gets the refusal it always got. The entry sets the
 * header itself on the bridge request it builds; nothing of the client's request is copied into a bridge call. Unsigned
 * (not in `LANE_BRIDGE_SIGNED_EXTRA_HEADERS`, which a bridge of a build before would verify without it): it says only
 * which document the entry parses, and grants nothing.
 */
export const LANE_ENTRY_READS_KEY_HELD_HEADER = "x-gray-entry-reads-key-held";

/**
 * The answer header a bridge that reads `account.admit`'s `bucket` sets on every answer, with the value `1`, for the reason
 * `LANE_BRIDGE_READS_ADMIT_POOL_HEADER` has: the documents are strict, and a bridge of a build before refuses the member.
 */
export const LANE_BRIDGE_READS_LIMIT_BUCKET_HEADER = "x-gray-bridge-reads-limit-bucket";

/**
 * The request header of an entry that reads a `key_rate_limit` refusal's `limit_reason`, with the value `1`, on every
 * `account.admit` it sends. A bridge puts the member on the refusal only for such an admit. Unsigned and the entry's own,
 * as `LANE_ENTRY_READS_KEY_HELD_HEADER`.
 */
export const LANE_ENTRY_READS_LIMIT_REASON_HEADER = "x-gray-entry-reads-limit-reason";

/**
 * The request header of an entry that reads a `duplicate` refusal's `running`, with the value `1`, on every
 * `account.admit` it sends. A bridge puts the member on the refusal only for such an admit. Unsigned and the entry's own,
 * as `LANE_ENTRY_READS_KEY_HELD_HEADER`.
 */
export const LANE_ENTRY_READS_RUNNING_HEADER = "x-gray-entry-reads-running";

/**
 * The answer header of a bridge that serves `account.raise` and whose operator turned narrowed holds on
 * (GRAY_HOLD_RAISE, workers/lane-bridge/src/hold-raise.ts), with the value `1`. An entry holds only the price of the
 * route it tries first once every answer of the last three minutes said so (gateway lane/remote/narrowing-word.ts); at the
 * first one without the header it holds for the dearest route, as an entry of a build before does. Unsigned: it chooses how much an entry holds and grants nothing. A bridge serves
 * `account.raise` whether or not it sends the header, so a request admitted before the switch went off still ends.
 */
export const LANE_BRIDGE_READS_HOLD_RAISE_HEADER = "x-gray-bridge-reads-hold-raise";

/**
 * The answer header by which a bridge tells entries how to bound a prompt's input (GRAY_BILLED_PREFIX,
 * workers/lane-bridge/src/billed-prefix.ts; docs/holds-billed-prefix.md): `on`, by what the endpoint billed for an earlier
 * prefix of it; `shadow`, by its body, saying what the prefix would have held. Without it, or with any other value, by
 * its body, as an entry of a build before does. Unsigned: it chooses how much an entry holds and grants nothing.
 */
export const LANE_BRIDGE_BILLED_PREFIX_HEADER = "x-gray-bridge-billed-prefix";
export type BilledPrefixMode = "off" | "shadow" | "on";

const admitRefusalSchema = z.union([
  z.object({ ok: z.literal(false), code: z.literal("moved"), shard_count: uintSchema }).strict(),
  // `exposure_room`: the shard's discount allowance left (debt mode). Parsed since debt mode's account change (2026-12-13);
  // a bridge sends it only in answer to an admit that carried an expected cost (`exposureRoomFor`).
  z.object({ ok: z.literal(false), code: z.literal("insufficient"), available: uintSchema, exposure_room: uintSchema.optional() }).strict(),
  // `held`: the key's limit held by its requests that have not finished (AdmitRefusal `held`). A bridge sends it only to an
  // entry whose admit said it reads it (LANE_ENTRY_READS_KEY_HELD_HEADER).
  z.object({ ok: z.literal(false), code: z.literal("key_limit"), remaining: uintSchema, reset_at_ms: uintSchema.nullable(), held: uintSchema.optional() }).strict(),
  // `limit_reason`: which limit was hit (AdmitRefusal `limitReason`), sent only to an entry whose admit said it reads it
  // (LANE_ENTRY_READS_LIMIT_REASON_HEADER). A word, not the list: a reason added later must not cost an entry the refusal.
  z.object({ ok: z.literal(false), code: z.literal("key_rate_limit"), limit: uintSchema, retry_after_ms: uintSchema, limit_reason: word.optional() }).strict(),
  z.object({ ok: z.literal(false), code: z.literal("free_disconnect_throttled"), retry_after_ms: uintSchema }).strict(),
  z.object({ ok: z.literal(false), code: z.enum(["revoked", "unknown_key"]) }).strict(),
  z.object({ ok: z.literal(false), code: z.literal("frozen"), reason: message, debt: uintSchema }).strict(),
  // `running`: the request that has the key has not ended (AdmitRefusal `running`), sent only to an entry whose admit said
  // it reads it (LANE_ENTRY_READS_RUNNING_HEADER).
  z.object({ ok: z.literal(false), code: z.enum(["duplicate", "conflict"]), message, running: z.literal(true).optional() }).strict(),
  z.object({ ok: z.literal(false), code: z.enum(["unavailable", "bad_request"]), message }).strict(),
]);

/** `AdmitResult`: a hold, or one of the shard's refusals. */
export const admitResultSchema = z.union([
  z.object({ ok: z.literal(true), token: holdTokenSchema, held: uintSchema, shard_count: uintSchema, version: uintSchema }).strict(),
  admitRefusalSchema,
]);

export type AdmitResultDto = z.infer<typeof admitResultSchema>;

/**
 * `CountInput`: a keyed request no admission counted, against its key's requests per minute at the shard
 * (r31, the product lead's decision 2 of 2026-10-24; `@gray/account` `AccountShard.count`).
 */
export const countInputSchema = z
  .object({
    shard: shardAddressSchema,
    home: regionSchema,
    key_id: id,
    wait_ms: uintSchema.refine((value) => value >= 1n, "the shard waits at least 1 ms"),
    min_version: uintSchema,
  })
  .strict();

export type CountInputDto = z.infer<typeof countInputSchema>;

/** `CountResult`: counted (or no limit to count), the minute's refusal, or the shard's own refusal. */
export const countResultSchema = z.union([
  z.object({ ok: z.literal(true), counted: z.boolean(), shard_count: uintSchema, version: uintSchema }).strict(),
  z.object({ ok: z.literal(false), code: z.literal("key_rate_limit"), limit: uintSchema, retry_after_ms: uintSchema }).strict(),
  z.object({ ok: z.literal(false), code: z.literal("free_disconnect_throttled"), retry_after_ms: uintSchema }).strict(),
  z.object({ ok: z.literal(false), code: z.literal("moved"), shard_count: uintSchema }).strict(),
  z.object({ ok: z.literal(false), code: z.enum(["revoked", "unknown_key"]) }).strict(),
  z.object({ ok: z.literal(false), code: z.enum(["unavailable", "bad_request"]), message }).strict(),
]);

export type CountResultDto = z.infer<typeof countResultSchema>;

/**
 * `RaiseInput`: an open hold's token and the bound wanted, absolute. Closed: the shard comes from the token (which the
 * call's signed target names too), and nothing here says what the request is, which route it goes to or what it may cost.
 */
export const raiseInputSchema = z
  .object({
    token: holdTokenSchema,
    min_bound: uintSchema.refine((value) => value >= 1n, "a bound is at least 1"),
    wait_ms: uintSchema.refine((value) => value >= 1n, "the shard waits at least 1 ms"),
  })
  .strict();

export type RaiseInputDto = z.infer<typeof raiseInputSchema>;

/** `RaiseResult`: the hold's token with its bound now, or why the hold was left as it was. */
export const raiseResultSchema = z.union([
  z.object({ ok: z.literal(true), token: holdTokenSchema, held: uintSchema, raised: z.boolean() }).strict(),
  z.object({ ok: z.literal(false), code: z.enum(["insufficient", "account_closed"]), available: uintSchema }).strict(),
  z.object({ ok: z.literal(false), code: z.literal("key_limit"), remaining: uintSchema }).strict(),
  z.object({ ok: z.literal(false), code: z.enum(["cap", "unsupported", "ended", "restarted", "unavailable", "bad_token", "wrong_shard", "bad_request"]), message }).strict(),
]);

export type RaiseResultDto = z.infer<typeof raiseResultSchema>;

/** `SettleInput`: the hold, the charge and the projection's columns (`meta` from allow.ts). */
export const settleInputSchema = z
  .object({
    token: holdTokenSchema,
    amount: uintSchema,
    evidence_hash: text(128).nullable(),
    provider: id.nullable(),
    payable: uintSchema.nullable(),
    accrual_id: id.nullable(),
    usage: scalarRecordSchema.nullable(),
    admission_signature: text(512).nullable(),
    meta: laneSettleMetaSchema.nullable(),
  })
  .strict();

export type SettleInputDto = z.infer<typeof settleInputSchema>;

const settleCodes = ["LG001", "LG002", "LG003", "LG004", "LG005", "bad_token", "wrong_shard", "bad_request", "unavailable"] as const satisfies readonly SettleCode[];
/** The settlement codes of `settlement.sql` plus the token's own (`@gray/account` `SettleCode`). */
export const settleCodeSchema = z.enum(settleCodes);

export const settleResultSchema = z.union([
  z.object({ ok: z.literal(true), amount: uintSchema, charge_seq: uintSchema.nullable(), overdraft: uintSchema, replay: z.boolean() }).strict(),
  z.object({ ok: z.literal(false), code: settleCodeSchema, message }).strict(),
]);

export type SettleResultDto = z.infer<typeof settleResultSchema>;

/** `ReleaseInput`: why nothing is charged, and the lane's closed detail (allow.ts). */
export const releaseInputSchema = z
  .object({
    token: holdTokenSchema,
    reason: text(512),
    detail: laneReleaseDetailSchema.nullable(),
    /**
     * `ReleaseInput.countedElsewhere`, sent only when true (the release of a superseded hold whose request another
     * admitted hold counted: its shard gives this hold's unit of the key's minute back), so a bridge older than it
     * reads every other release. Deploy the bridge before the CVM (IMPLEMENTATION_NOTES).
     */
    counted_elsewhere: z.literal(true).optional(),
  })
  .strict();

export type ReleaseInputDto = z.infer<typeof releaseInputSchema>;

const priorEndSchema = z.object({ outcome: accountOutcomeSchema, reason: text(512).nullable() }).strict();

/** `ReleaseResult`: whether this call released the hold, and how it had already ended. */
export const releaseResultSchema = z.union([
  z.object({ ok: z.literal(true), released: z.boolean(), prior: priorEndSchema.optional() }).strict(),
  z.object({ ok: z.literal(false), code: z.enum(["bad_token", "wrong_shard", "bad_request", "unavailable"]), message }).strict(),
]);

export type ReleaseResultDto = z.infer<typeof releaseResultSchema>;

/**
 * `account.keyRevoked`: read-only revocation check against a workspace's account root (`AccountDO.keyRevoked`)
 * while the snapshot is stale. `home` is mandatory so the bridge places the root stub with `{ locationHint: home }` (C51).
 */
export const keyRevokedInputSchema = z
  .object({
    workspace: id,
    home: regionSchema,
    key_id: id,
  })
  .strict();

export type KeyRevokedInputDto = z.infer<typeof keyRevokedInputSchema>;

export interface KeyRevokedInput {
  readonly workspace: string;
  readonly home: Region;
  readonly keyId: string;
}

export const keyRevokedResultSchema = z
  .object({
    revoked: z.boolean(),
  })
  .strict();

export type KeyRevokedResultDto = z.infer<typeof keyRevokedResultSchema>;

export interface KeyRevokedResult {
  readonly revoked: boolean;
}

// -------------------------------------------------------------------------------------------
// DTO <-> the Durable Object's types. The only place a bigint and a JS number meet (ints.ts).
// -------------------------------------------------------------------------------------------

function shardOf(dto: ShardAddressDto): ShardAddress {
  return { workspace: dto.workspace, region: dto.region as ShardAddress["region"], index: asNumber(dto.index, "shard.index") };
}

function shardDto(shard: ShardAddress): ShardAddressDto {
  return { workspace: shard.workspace, region: shard.region, index: asBigint(shard.index, "shard.index") };
}

export function holdTokenOf(dto: HoldTokenDto): HoldToken {
  return {
    v: TOKEN_VERSION,
    shard: shardOf(dto.shard),
    epoch: asNumber(dto.epoch, "epoch"),
    seq: asNumber(dto.seq, "seq"),
    requestKey: dto.request_key,
    clientKey: dto.client_key,
    attempt: asNumber(dto.attempt, "attempt"),
    keyId: dto.key_id,
    keyPeriod: dto.key_period === null ? null : asNumber(dto.key_period, "key_period"),
    bound: asNumber(dto.bound, "bound"),
    held: asNumber(dto.held, "held"),
    requestAt: asNumber(dto.request_at, "request_at"),
    issuedAt: asNumber(dto.issued_at, "issued_at"),
    expiresAt: asNumber(dto.expires_at, "expires_at"),
    kid: dto.kid,
    sig: dto.sig,
    ...(dto.settlement_mode === undefined ? {} : { settlementMode: dto.settlement_mode }),
    ...(dto.private_pool_id === undefined ? {} : { privatePoolId: dto.private_pool_id }),
    ...(dto.clearing_version === undefined ? {} : { clearingVersion: asNumber(dto.clearing_version, "clearing_version") }),
    ...(dto.reserved_worst_case_loss === undefined ? {} : { reservedWorstCaseLoss: asNumber(dto.reserved_worst_case_loss, "reserved_worst_case_loss") }),
    ...(dto.key_tail === undefined ? {} : { keyTail: asNumber(dto.key_tail, "key_tail") }),
    ...(dto.commitment_id === undefined ? {} : { commitmentId: dto.commitment_id }),
    ...(dto.commit_share === undefined ? {} : { commitShare: asNumber(dto.commit_share, "commit_share") }),
  };
}

export function holdTokenDtoOf(token: HoldToken): HoldTokenDto {
  return {
    v: BigInt(TOKEN_VERSION),
    shard: shardDto(token.shard),
    epoch: asBigint(token.epoch, "epoch"),
    seq: asBigint(token.seq, "seq"),
    request_key: token.requestKey,
    client_key: token.clientKey,
    attempt: asBigint(token.attempt, "attempt"),
    key_id: token.keyId,
    key_period: token.keyPeriod === null ? null : asBigint(token.keyPeriod, "keyPeriod"),
    bound: asBigint(token.bound, "bound"),
    held: asBigint(token.held, "held"),
    request_at: asBigint(token.requestAt, "requestAt"),
    issued_at: asBigint(token.issuedAt, "issuedAt"),
    expires_at: asBigint(token.expiresAt, "expiresAt"),
    kid: token.kid,
    sig: token.sig,
    ...(token.settlementMode === undefined ? {} : { settlement_mode: token.settlementMode }),
    ...(token.privatePoolId === undefined ? {} : { private_pool_id: token.privatePoolId }),
    ...(token.clearingVersion === undefined ? {} : { clearing_version: asBigint(token.clearingVersion, "clearingVersion") }),
    ...(token.reservedWorstCaseLoss === undefined ? {} : { reserved_worst_case_loss: asBigint(token.reservedWorstCaseLoss, "reservedWorstCaseLoss") }),
    ...(token.keyTail === undefined ? {} : { key_tail: asBigint(token.keyTail, "keyTail") }),
    ...(token.commitmentId === undefined ? {} : { commitment_id: token.commitmentId }),
    ...(token.commitShare === undefined ? {} : { commit_share: asBigint(token.commitShare, "commitShare") }),
  };
}

export function admitInputOf(dto: AdmitInputDto): AdmitInput {
  return {
    shard: shardOf(dto.shard),
    requestKey: dto.request_key,
    clientKey: dto.client_key,
    home: dto.home as AdmitInput["home"],
    flow: dto.flow,
    attempt: asNumber(dto.attempt, "attempt"),
    requestAt: asNumber(dto.request_at, "request_at"),
    waitMs: asNumber(dto.wait_ms, "wait_ms"),
    keyId: dto.key_id,
    bound: asNumber(dto.bound, "bound"),
    expectedCost: dto.expected_cost === null ? null : asNumber(dto.expected_cost, "expected_cost"),
    minVersion: asNumber(dto.min_version, "min_version"),
    lifetimeMs: dto.lifetime_ms === null ? null : asNumber(dto.lifetime_ms, "lifetime_ms"),
    ...(dto.counts_rate === undefined ? {} : { countsRate: dto.counts_rate }),
    // The pool alone: the bridge binds its settlement mode before the shard's settlement policy reads it.
    ...(dto.private_pool_id === undefined ? {} : { privatePoolId: dto.private_pool_id }),
    ...(dto.bucket === undefined ? {} : { bucket: dto.bucket as NonNullable<AdmitInput["bucket"]> }),
  };
}

/**
 * The admit's pool id for the wire, or undefined when it names none. A lane admit names a pool by its id alone and
 * carries no settlement mode or tariff claims: an input that names any, other than the public mode, is a caller's bug
 * the wire cannot express, and throws rather than reaching the shard as some other admit.
 */
function admitPoolOf(input: AdmitInput): string | undefined {
  const mode = input.settlementMode;
  if (mode !== undefined && mode !== "public") throw new BridgeWireError("invalid_document", "settlementMode", "a lane admit names its pool by id, with no settlement mode");
  if ((input.clearingVersion ?? null) !== null || (input.reservedWorstCaseLoss ?? null) !== null) throw new BridgeWireError("invalid_document", "clearingVersion", "a lane admit carries no tariff claims");
  return input.privatePoolId ?? undefined;
}

export function admitInputDtoOf(input: AdmitInput): AdmitInputDto {
  const pool = admitPoolOf(input);
  return {
    shard: shardDto(input.shard),
    request_key: input.requestKey,
    client_key: input.clientKey,
    home: input.home,
    flow: input.flow,
    attempt: asBigint(input.attempt, "attempt"),
    request_at: asBigint(input.requestAt, "requestAt"),
    wait_ms: asBigint(input.waitMs, "waitMs"),
    key_id: input.keyId,
    bound: asBigint(input.bound, "bound"),
    expected_cost: input.expectedCost === null ? null : asBigint(input.expectedCost, "expectedCost"),
    min_version: asBigint(input.minVersion, "minVersion"),
    lifetime_ms: input.lifetimeMs === null || input.lifetimeMs === undefined ? null : asBigint(input.lifetimeMs, "lifetimeMs"),
    // Absent is true: only a later admission of a request already counted says so.
    ...(input.countsRate === false ? { counts_rate: false as const } : {}),
    ...(pool === undefined ? {} : { private_pool_id: pool }),
    ...(input.bucket === undefined ? {} : { bucket: input.bucket }),
  };
}

export function countInputOf(dto: CountInputDto): CountInput {
  return { shard: shardOf(dto.shard), home: dto.home as CountInput["home"], keyId: dto.key_id, waitMs: asNumber(dto.wait_ms, "wait_ms"), minVersion: asNumber(dto.min_version, "min_version") };
}

export function countInputDtoOf(input: CountInput): CountInputDto {
  return { shard: shardDto(input.shard), home: input.home, key_id: input.keyId, wait_ms: asBigint(input.waitMs, "waitMs"), min_version: asBigint(input.minVersion, "minVersion") };
}

export function countResultOf(dto: CountResultDto): CountResult {
  if (dto.ok) return { ok: true, counted: dto.counted, shardCount: asNumber(dto.shard_count, "shard_count"), version: asNumber(dto.version, "version") };
  switch (dto.code) {
    case "key_rate_limit":
      return { ok: false, code: "key_rate_limit", limit: asNumber(dto.limit, "limit"), retryAfterMs: asNumber(dto.retry_after_ms, "retry_after_ms") };
    case "free_disconnect_throttled":
      return { ok: false, code: "free_disconnect_throttled", retryAfterMs: asNumber(dto.retry_after_ms, "retry_after_ms") };
    case "moved":
      return { ok: false, code: "moved", shardCount: asNumber(dto.shard_count, "shard_count") };
    case "revoked":
    case "unknown_key":
      return { ok: false, code: dto.code };
    case "unavailable":
    case "bad_request":
      return { ok: false, code: dto.code, message: dto.message };
  }
}

export function countResultDtoOf(result: CountResult): CountResultDto {
  if (result.ok) return { ok: true, counted: result.counted, shard_count: asBigint(result.shardCount, "shardCount"), version: asBigint(result.version, "version") };
  switch (result.code) {
    case "key_rate_limit":
      return { ok: false, code: "key_rate_limit", limit: asBigint(result.limit, "limit"), retry_after_ms: asBigint(result.retryAfterMs, "retryAfterMs") };
    case "free_disconnect_throttled":
      return { ok: false, code: "free_disconnect_throttled", retry_after_ms: asBigint(result.retryAfterMs, "retryAfterMs") };
    case "moved":
      return { ok: false, code: "moved", shard_count: asBigint(result.shardCount, "shardCount") };
    case "revoked":
    case "unknown_key":
      return { ok: false, code: result.code };
    case "unavailable":
    case "bad_request":
      return { ok: false, code: result.code, message: result.message };
  }
}

export function admitResultOf(dto: AdmitResultDto): AdmitResult {
  if (dto.ok) {
    return { ok: true, token: holdTokenOf(dto.token), held: asNumber(dto.held, "held"), shardCount: asNumber(dto.shard_count, "shard_count"), version: asNumber(dto.version, "version") };
  }
  switch (dto.code) {
    case "moved":
      return { ok: false, code: "moved", shardCount: asNumber(dto.shard_count, "shard_count") };
    case "insufficient":
      return {
        ok: false,
        code: "insufficient",
        available: asNumber(dto.available, "available"),
        ...(dto.exposure_room === undefined ? {} : { exposureRoom: asNumber(dto.exposure_room, "exposure_room") }),
      };
    case "key_limit":
      return {
        ok: false,
        code: "key_limit",
        remaining: asNumber(dto.remaining, "remaining"),
        resetAtMs: dto.reset_at_ms === null ? null : asNumber(dto.reset_at_ms, "reset_at_ms"),
        ...(dto.held === undefined ? {} : { held: asNumber(dto.held, "held") }),
      };
    case "key_rate_limit":
      return {
        ok: false,
        code: "key_rate_limit",
        limit: asNumber(dto.limit, "limit"),
        retryAfterMs: asNumber(dto.retry_after_ms, "retry_after_ms"),
        ...(dto.limit_reason === undefined ? {} : { limitReason: dto.limit_reason as NonNullable<Extract<AdmitRefusal, { code: "key_rate_limit" }>["limitReason"]> }),
      };
    case "free_disconnect_throttled":
      return { ok: false, code: "free_disconnect_throttled", retryAfterMs: asNumber(dto.retry_after_ms, "retry_after_ms") };
    case "revoked":
    case "unknown_key":
      return { ok: false, code: dto.code };
    case "frozen":
      return { ok: false, code: "frozen", reason: dto.reason, debt: asNumber(dto.debt, "debt") };
    case "duplicate":
    case "conflict":
      return { ok: false, code: dto.code, message: dto.message, ...(dto.running === undefined ? {} : { running: dto.running }) };
    case "unavailable":
    case "bad_request":
      return { ok: false, code: dto.code, message: dto.message };
  }
}

/**
 * Whether the answer to `input` may carry an `insufficient` refusal's `exposure_room` (parser before producer). The
 * member is new to a strict schema: a lane whose lane-wire predates its parser (debt mode's account change, 2026-12-13)
 * refuses the whole admit answer that carries it. Only a lane with debt mode's gateway change, which came after that
 * parser, ever sends an `expected_cost`; before it every lane admit sent null. So an admit that carries one comes from a
 * lane that parses the member, whatever release the lane runs, and an admit without one gets the refusal as before. The
 * room is of no use to such a lane anyway: sizing reads it only for a hold with an expectation (gateway sizing.ts).
 */
export function exposureRoomFor(input: Pick<AdmitInput, "expectedCost">): boolean {
  return input.expectedCost !== null;
}

/**
 * `AdmitResult` as the bridge answers it. `options.exposureRoom` (`exposureRoomFor` of the admit answered) lets an
 * `insufficient` refusal carry the shard's discount room; without it the member is left out, which every lane parses.
 * `options.readsKeyHeld`: the admit carried LANE_ENTRY_READS_KEY_HELD_HEADER, so a `key_limit` refusal carries its
 * `held`; without it the refusal is the one every entry parsed before the member. `options.readsLimitReason`, the same for
 * a `key_rate_limit` refusal's `limit_reason` and LANE_ENTRY_READS_LIMIT_REASON_HEADER; `options.readsRunning`, for a
 * `duplicate` refusal's `running` and LANE_ENTRY_READS_RUNNING_HEADER.
 */
export function admitResultDtoOf(
  result: AdmitResult,
  options: { readonly exposureRoom?: boolean; readonly readsKeyHeld?: boolean; readonly readsLimitReason?: boolean; readonly readsRunning?: boolean } = {},
): AdmitResultDto {
  if (result.ok) {
    return {
      ok: true,
      token: holdTokenDtoOf(result.token),
      held: asBigint(result.held, "held"),
      shard_count: asBigint(result.shardCount, "shardCount"),
      version: asBigint(result.version, "version"),
    };
  }
  const refusal: AdmitRefusal = result;
  switch (refusal.code) {
    case "moved":
      return { ok: false, code: "moved", shard_count: asBigint(refusal.shardCount, "shardCount") };
    case "insufficient":
      return {
        ok: false,
        code: "insufficient",
        available: asBigint(refusal.available, "available"),
        ...(options.exposureRoom === true && refusal.exposureRoom !== undefined ? { exposure_room: asBigint(refusal.exposureRoom, "exposureRoom") } : {}),
      };
    case "key_limit":
      // `held` only to an entry that said it reads it: an entry of a build before would refuse the member (strict schema).
      return {
        ok: false,
        code: "key_limit",
        remaining: asBigint(refusal.remaining, "remaining"),
        reset_at_ms: refusal.resetAtMs === null ? null : asBigint(refusal.resetAtMs, "resetAtMs"),
        ...(options.readsKeyHeld === true && refusal.held !== undefined ? { held: asBigint(refusal.held, "held") } : {}),
      };
    case "key_rate_limit":
      return {
        ok: false,
        code: "key_rate_limit",
        limit: asBigint(refusal.limit, "limit"),
        retry_after_ms: asBigint(refusal.retryAfterMs, "retryAfterMs"),
        ...(options.readsLimitReason === true && refusal.limitReason !== undefined ? { limit_reason: refusal.limitReason } : {}),
      };
    case "free_disconnect_throttled":
      return { ok: false, code: "free_disconnect_throttled", retry_after_ms: asBigint(refusal.retryAfterMs, "retryAfterMs") };
    case "revoked":
    case "unknown_key":
      return { ok: false, code: refusal.code };
    case "frozen":
      return { ok: false, code: "frozen", reason: refusal.reason, debt: asBigint(refusal.debt, "debt") };
    case "duplicate":
    case "conflict":
      return { ok: false, code: refusal.code, message: refusal.message, ...(options.readsRunning === true && refusal.running === true ? { running: true } : {}) };
    case "unavailable":
    case "bad_request":
      return { ok: false, code: refusal.code, message: refusal.message };
  }
}

export function raiseInputOf(dto: RaiseInputDto): RaiseInput {
  return { token: holdTokenOf(dto.token), minBound: asNumber(dto.min_bound, "min_bound"), waitMs: asNumber(dto.wait_ms, "wait_ms") };
}

export function raiseInputDtoOf(input: RaiseInput): RaiseInputDto {
  return { token: holdTokenDtoOf(input.token), min_bound: asBigint(input.minBound, "minBound"), wait_ms: asBigint(input.waitMs, "waitMs") };
}

export function raiseResultOf(dto: RaiseResultDto): RaiseResult {
  if (dto.ok) return { ok: true, token: holdTokenOf(dto.token), held: asNumber(dto.held, "held"), raised: dto.raised };
  switch (dto.code) {
    case "insufficient":
    case "account_closed":
      return { ok: false, code: dto.code, available: asNumber(dto.available, "available") };
    case "key_limit":
      return { ok: false, code: "key_limit", remaining: asNumber(dto.remaining, "remaining") };
    default:
      return { ok: false, code: dto.code, message: dto.message };
  }
}

export function raiseResultDtoOf(result: RaiseResult): RaiseResultDto {
  if (result.ok) return { ok: true, token: holdTokenDtoOf(result.token), held: asBigint(result.held, "held"), raised: result.raised };
  switch (result.code) {
    case "insufficient":
    case "account_closed":
      return { ok: false, code: result.code, available: asBigint(result.available, "available") };
    case "key_limit":
      return { ok: false, code: "key_limit", remaining: asBigint(result.remaining, "remaining") };
    default:
      return { ok: false, code: result.code, message: result.message };
  }
}

export function settleInputOf(dto: SettleInputDto): SettleInput {
  return {
    token: holdTokenOf(dto.token),
    amount: asNumber(dto.amount, "amount"),
    evidenceHash: dto.evidence_hash,
    provider: dto.provider,
    payable: dto.payable === null ? null : asNumber(dto.payable, "payable"),
    accrualId: dto.accrual_id,
    usage: dto.usage as ScalarRecord | null,
    admissionSignature: dto.admission_signature,
    // The wire's meta is the lane's allow-list; the shard takes the DO-facing record (numbers).
    meta: settleMetaValueOf(dto.meta),
  };
}

export function settleInputDtoOf(input: SettleInput): SettleInputDto {
  return {
    token: holdTokenDtoOf(input.token),
    amount: asBigint(input.amount, "amount"),
    evidence_hash: input.evidenceHash,
    provider: input.provider,
    payable: input.payable === null ? null : asBigint(input.payable, "payable"),
    accrual_id: input.accrualId,
    usage: input.usage,
    admission_signature: input.admissionSignature,
    // The main lane's meta is an open record; the lane's is the closed allow-list. Projecting here
    // means a caller cannot accidentally put `client` on the wire by building a SettleInput.
    meta: laneSettleMetaOf(input.meta),
  };
}

export function settleResultOf(dto: SettleResultDto): SettleResult {
  if (dto.ok) return { ok: true, amount: asNumber(dto.amount, "amount"), chargeSeq: dto.charge_seq === null ? null : asNumber(dto.charge_seq, "charge_seq"), overdraft: asNumber(dto.overdraft, "overdraft"), replay: dto.replay };
  return { ok: false, code: dto.code, message: dto.message };
}

export function settleResultDtoOf(result: SettleResult): SettleResultDto {
  if (result.ok) {
    return { ok: true, amount: asBigint(result.amount, "amount"), charge_seq: result.chargeSeq === null ? null : asBigint(result.chargeSeq, "chargeSeq"), overdraft: asBigint(result.overdraft, "overdraft"), replay: result.replay };
  }
  return { ok: false, code: result.code, message: result.message };
}

export function releaseInputOf(dto: ReleaseInputDto): ReleaseInput {
  return { token: holdTokenOf(dto.token), reason: dto.reason, detail: releaseDetailValueOf(dto.detail), ...(dto.counted_elsewhere === true ? { countedElsewhere: true } : {}) };
}

export function releaseInputDtoOf(input: ReleaseInput): ReleaseInputDto {
  // As with `meta`: the lane's detail is the closed allow-list, projected here so a caller that
  // built the main lane's record cannot send `why` or `client` by accident.
  return { token: holdTokenDtoOf(input.token), reason: input.reason, detail: laneReleaseDetailOf(input.detail), ...(input.countedElsewhere === true ? { counted_elsewhere: true as const } : {}) };
}

export function releaseResultOf(dto: ReleaseResultDto): ReleaseResult {
  if (!dto.ok) return { ok: false, code: dto.code, message: dto.message };
  const prior: PriorEnd | undefined = dto.prior === undefined ? undefined : { outcome: dto.prior.outcome, reason: dto.prior.reason };
  return prior === undefined ? { ok: true, released: dto.released } : { ok: true, released: dto.released, prior };
}

export function releaseResultDtoOf(result: ReleaseResult): ReleaseResultDto {
  if (!result.ok) return { ok: false, code: result.code, message: result.message };
  return result.prior === undefined ? { ok: true, released: result.released } : { ok: true, released: result.released, prior: { outcome: result.prior.outcome, reason: result.prior.reason } };
}

export function keyRevokedInputOf(dto: KeyRevokedInputDto): KeyRevokedInput {
  return { workspace: dto.workspace, home: dto.home as Region, keyId: dto.key_id };
}

export function keyRevokedInputDtoOf(input: KeyRevokedInput): KeyRevokedInputDto {
  return { workspace: input.workspace, home: input.home, key_id: input.keyId };
}

export function keyRevokedResultOf(dto: KeyRevokedResultDto): KeyRevokedResult {
  return { revoked: dto.revoked };
}

export function keyRevokedResultDtoOf(result: KeyRevokedResult): KeyRevokedResultDto {
  return { revoked: result.revoked };
}

