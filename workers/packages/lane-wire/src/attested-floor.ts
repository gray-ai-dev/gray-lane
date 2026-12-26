import { z } from "zod";
import { ATTESTED_CLUSTER_PATTERN, SESSION_ID_PATTERN } from "./attested-sessions.ts";
import { BridgeWireError, fromZod } from "./error.ts";
import { asBigint, asNumber, uintSchema } from "./ints.ts";

/**
 * Pure cross-replica transparency-log floor CAS reducer and wire contracts for
 * `attested.floor_advance`, `attested.floor_read`, and `attested.floor_lift_quarantine`.
 *
 * Each attested upstream log identity has one Durable Object target keyed by its 64-hex genesis
 * hash (`attested-upstream/<genesis>`), never by the provider-chosen `cluster` label (which is
 * retained only as informative metadata on floor snapshots and alerts). Once equivocation is
 * observed (genesis mismatch or conflicting hash at a previously seen sequence number), the floor
 * latches into `quarantined` and refuses all subsequent proposals, including higher sequence
 * numbers, until an operator explicitly clears it through `attested.floor_lift_quarantine`.
 * A proposal with a lower sequence number and no hash conflict returns non-quarantining `behind`
 * without persisting so honest stale replica races force a re-fetch instead of poisoning the floor.
 *
 * PR 3b-1 bridge verification: `gray-lane-bridge` verifies hardware-signed `ca_evidence` and
 * `genesis_entry` checkpoints against the environment's verified signed release list's
 * `attested_upstreams` trust anchors and Intel DCAP collateral before touching
 * `LaneAttestedUpstreamDO`. Proposals that fail verification return 4xx without touching or
 * quarantining the Durable Object. Once verified, the bridge forwards only the compact
 * `AttestedFloorDoAdvanceDto` (`attestedFloorDoAdvanceSchema`, omitting raw `ca_evidence` and
 * `genesis_entry`) over DO RPC to `LaneAttestedUpstreamDO.advance`.
 */

/**
 * Hard wire body cap for `attested.floor_advance` (256 KiB): covers ~10 KiB `ca_evidence`
 * plus ~53 KiB `genesis_entry` with >4x headroom.
 */
export const ATTESTED_FLOOR_ADVANCE_MAX_BYTES = 256 * 1024;

/**
 * Hard wire body cap for `attested.allowlist_advance` (256 KiB): a `fides-cvm/v1` allowlist answer was 19 KB on
 * 2026-12-23, and it is quoted again inside this JSON body.
 */
export const ATTESTED_ALLOWLIST_ADVANCE_MAX_BYTES = 256 * 1024;

export const ATTESTED_EQUIVOCATION_REASONS = ["genesis_mismatch", "seq_hash_conflict"] as const;
export type AttestedEquivocationReason = (typeof ATTESTED_EQUIVOCATION_REASONS)[number];

export const ATTESTED_FLOOR_OUTCOMES = ["initialized", "advanced", "unchanged", "behind", "equivocated", "quarantined"] as const;
export type AttestedFloorOutcome = (typeof ATTESTED_FLOOR_OUTCOMES)[number];

export const ATTESTED_UPSTREAM_TARGET_PREFIX = "attested-upstream/" as const;

const ENDPOINT_ID_PATTERN = /^[A-Za-z0-9_.:-]{1,128}$/;
const OPERATOR_ID_PATTERN = /^[A-Za-z0-9_.@:-]{1,128}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_PATTERN = /[\x00-\x1f\x7f]/;

/** Returns `attested-upstream/<genesis>` after validating `genesis` as 64 lowercase hex digits. */
export function attestedUpstreamTarget(genesis: string): string {
  if (!SESSION_ID_PATTERN.test(genesis)) {
    throw new BridgeWireError("invalid_target", null, "an attested upstream genesis hash must be 64 lowercase hex digits");
  }
  return `${ATTESTED_UPSTREAM_TARGET_PREFIX}${genesis}`;
}

export interface AttestedFloorState {
  readonly cluster: string;
  readonly genesis: string;
  readonly highSeq: number;
  readonly highHash: string;
  readonly seenSeqHashes: Readonly<Record<string, string>>;
  readonly quarantined: boolean;
  readonly quarantineReason: AttestedEquivocationReason | null;
  readonly quarantineEndpointId: string | null;
  readonly quarantinedAtMs: number | null;
}

export interface AttestedFloorProposal {
  readonly cluster: string;
  readonly endpointId: string;
  readonly genesis: string;
  readonly seq: number;
  readonly hash: string;
  readonly nowMs: number;
}

export interface AttestedFloorStepResult {
  readonly outcome: AttestedFloorOutcome;
  readonly persist: boolean;
  readonly equivocated: boolean;
  readonly state: AttestedFloorState;
}

function assertValidProposal(proposal: AttestedFloorProposal): void {
  if (!ATTESTED_CLUSTER_PATTERN.test(proposal.cluster)) {
    throw new BridgeWireError("invalid_target", "cluster", "invalid attested cluster id");
  }
  if (!ENDPOINT_ID_PATTERN.test(proposal.endpointId)) {
    throw new BridgeWireError("invalid_document", "endpointId", "invalid endpoint id");
  }
  if (!SESSION_ID_PATTERN.test(proposal.genesis)) {
    throw new BridgeWireError("invalid_document", "genesis", "genesis must be 64 lowercase hex digits");
  }
  if (!SESSION_ID_PATTERN.test(proposal.hash)) {
    throw new BridgeWireError("invalid_document", "hash", "hash must be 64 lowercase hex digits");
  }
  if (!Number.isSafeInteger(proposal.seq) || proposal.seq < 0) {
    throw new BridgeWireError("integer_range", "seq", "seq must be a non-negative safe integer");
  }
  if (!Number.isSafeInteger(proposal.nowMs) || proposal.nowMs < 0) {
    throw new BridgeWireError("integer_range", "nowMs", "nowMs must be a non-negative safe integer");
  }
}

/**
 * Pure CAS state transition for a genesis-keyed transparency-log floor.
 *
 * Precedence:
 * 1. `state !== null && state.quarantined` -> `quarantined` (no write)
 * 2. `state === null` -> `initialized` (persists initial floor and `seenSeqHashes[seq]`)
 * 3. `proposal.genesis !== state.genesis` -> `genesis_mismatch` (defense-in-depth; quarantines)
 * 4. Conflicting hash at a previously seen sequence number (`seen !== undefined && seen !== hash`
 *    or `seq === highSeq && hash !== highHash`) -> `seq_hash_conflict` (quarantines)
 * 5. `proposal.seq < state.highSeq` -> `behind` (non-quarantining, no write; entry must not pin
 *    and must re-fetch)
 * 6. `proposal.seq === state.highSeq && proposal.hash === state.highHash` -> `unchanged` (no write)
 * 7. `proposal.seq > state.highSeq` -> `advanced` (persists new high watermark and records `seenSeqHashes`)
 *
 * Bridge callers verify the hardware-signed `ca_evidence` and `genesis_entry` checkpoint against
 * the verified signed release list's `attested_upstreams` anchor and DCAP collateral before
 * forwarding the compact verified proposal to `LaneAttestedUpstreamDO`.
 */
export function advanceAttestedFloor(state: AttestedFloorState | null, proposal: AttestedFloorProposal): AttestedFloorStepResult {
  assertValidProposal(proposal);
  if (state !== null && state.quarantined) {
    return { outcome: "quarantined", persist: false, equivocated: false, state };
  }
  const seqKey = String(proposal.seq);
  if (state === null) {
    return {
      outcome: "initialized",
      persist: true,
      equivocated: false,
      state: {
        cluster: proposal.cluster,
        genesis: proposal.genesis,
        highSeq: proposal.seq,
        highHash: proposal.hash,
        seenSeqHashes: { [seqKey]: proposal.hash },
        quarantined: false,
        quarantineReason: null,
        quarantineEndpointId: null,
        quarantinedAtMs: null,
      },
    };
  }
  const quarantine = (reason: AttestedEquivocationReason): AttestedFloorStepResult => ({
    outcome: "equivocated",
    persist: true,
    equivocated: true,
    state: {
      ...state,
      quarantined: true,
      quarantineReason: reason,
      quarantineEndpointId: proposal.endpointId,
      quarantinedAtMs: proposal.nowMs,
    },
  });
  if (proposal.genesis !== state.genesis) {
    return quarantine("genesis_mismatch");
  }
  const seen = Object.hasOwn(state.seenSeqHashes, seqKey) ? state.seenSeqHashes[seqKey] : undefined;
  if ((seen !== undefined && seen !== proposal.hash) || (proposal.seq === state.highSeq && proposal.hash !== state.highHash)) {
    return quarantine("seq_hash_conflict");
  }
  if (proposal.seq < state.highSeq) {
    return { outcome: "behind", persist: false, equivocated: false, state };
  }
  if (proposal.seq === state.highSeq && proposal.hash === state.highHash) {
    return { outcome: "unchanged", persist: false, equivocated: false, state };
  }
  return {
    outcome: "advanced",
    persist: true,
    equivocated: false,
    state: {
      ...state,
      highSeq: proposal.seq,
      highHash: proposal.hash,
      seenSeqHashes: { ...state.seenSeqHashes, [seqKey]: proposal.hash },
    },
  };
}

const hex64 = z.string().regex(SESSION_ID_PATTERN, "64 lowercase hex digits");
const clusterSchema = z.string().regex(ATTESTED_CLUSTER_PATTERN, "1-128 characters starting with [A-Za-z0-9] followed by [A-Za-z0-9._:-]");
const endpointIdSchema = z.string().regex(ENDPOINT_ID_PATTERN, "1-128 characters of [A-Za-z0-9_.:-]");
const operatorIdSchema = z.string().regex(OPERATOR_ID_PATTERN, "1-128 characters of [A-Za-z0-9_.@:-]");
const liftReasonSchema = z
  .string()
  .refine((s) => !CONTROL_CHAR_PATTERN.test(s), "no control characters")
  .pipe(z.string().trim().min(10, "reason must be 10-500 characters").max(500, "reason must be 10-500 characters"));

export const attestedFloorSnapshotSchema = z
  .object({
    cluster: clusterSchema,
    genesis: hex64,
    high_seq: uintSchema,
    high_hash: hex64,
  })
  .strict();
export type AttestedFloorSnapshotDto = z.infer<typeof attestedFloorSnapshotSchema>;

export const attestedFloorDoAdvanceSchema = z
  .object({
    genesis: hex64,
    cluster: clusterSchema,
    endpoint_id: endpointIdSchema,
    seq: uintSchema,
    hash: hex64,
  })
  .strict();
export type AttestedFloorDoAdvanceDto = z.infer<typeof attestedFloorDoAdvanceSchema>;

export const attestedFloorAdvanceRequestSchema = z
  .object({
    genesis: hex64,
    cluster: clusterSchema,
    endpoint_id: endpointIdSchema,
    seq: uintSchema,
    hash: hex64,
    ca_evidence: z.string().min(1).max(ATTESTED_FLOOR_ADVANCE_MAX_BYTES),
    genesis_entry: z.string().min(1).max(ATTESTED_FLOOR_ADVANCE_MAX_BYTES),
  })
  .strict();
export type AttestedFloorAdvanceRequestDto = z.infer<typeof attestedFloorAdvanceRequestSchema>;

/**
 * `attested.allowlist_advance`: the same floor for a `fides-cvm/v1` upstream, whose log is its owners' allowlist. The
 * floor's `genesis` is the anchor's floor key, `seq` the allowlist's version and `hash` the SHA-256 of its text; the
 * bridge reads both from the allowlist it verified, so the request does not state them.
 */
export const attestedAllowlistAdvanceRequestSchema = z
  .object({
    genesis: hex64,
    endpoint_id: endpointIdSchema,
    allowlist: z.string().min(1).max(ATTESTED_ALLOWLIST_ADVANCE_MAX_BYTES),
  })
  .strict();
export type AttestedAllowlistAdvanceRequestDto = z.infer<typeof attestedAllowlistAdvanceRequestSchema>;

export const attestedFloorAdvanceAnswerSchema = z
  .object({
    outcome: z.enum(ATTESTED_FLOOR_OUTCOMES),
    floor: attestedFloorSnapshotSchema,
    quarantined: z.boolean(),
    quarantine_reason: z.enum(ATTESTED_EQUIVOCATION_REASONS).nullable(),
  })
  .strict()
  .refine(
    (a) => (a.quarantined ? a.quarantine_reason !== null : a.quarantine_reason === null),
    "quarantine_reason must be non-null if and only if quarantined is true",
  )
  .refine(
    (a) => (a.outcome === "equivocated" || a.outcome === "quarantined" ? a.quarantined === true : a.quarantined === false),
    "equivocated and quarantined outcomes require quarantined === true",
  );
export type AttestedFloorAdvanceAnswerDto = z.infer<typeof attestedFloorAdvanceAnswerSchema>;

export const attestedFloorReadRequestSchema = z
  .object({
    genesis: hex64,
  })
  .strict();
export type AttestedFloorReadRequestDto = z.infer<typeof attestedFloorReadRequestSchema>;

export const attestedFloorReadAnswerSchema = z
  .object({
    floor: attestedFloorSnapshotSchema.nullable(),
    quarantined: z.boolean(),
    quarantine_reason: z.enum(ATTESTED_EQUIVOCATION_REASONS).nullable(),
  })
  .strict()
  .refine(
    (a) => (a.quarantined ? a.quarantine_reason !== null && a.floor !== null : a.quarantine_reason === null),
    "quarantined requires both floor and quarantine_reason",
  );
export type AttestedFloorReadAnswerDto = z.infer<typeof attestedFloorReadAnswerSchema>;

export const attestedFloorLiftQuarantineRequestSchema = z
  .object({
    genesis: hex64,
    operator: operatorIdSchema,
    reason: liftReasonSchema,
  })
  .strict();
export type AttestedFloorLiftQuarantineRequestDto = z.infer<typeof attestedFloorLiftQuarantineRequestSchema>;

export const attestedFloorLiftQuarantineAnswerSchema = z
  .object({
    lifted: z.literal(true),
    audit_id: z.string().min(1).max(128),
    lifted_at_ms: uintSchema,
    cleared_floor: attestedFloorSnapshotSchema,
    cleared_quarantine_reason: z.enum(ATTESTED_EQUIVOCATION_REASONS),
  })
  .strict();
export type AttestedFloorLiftQuarantineAnswerDto = z.infer<typeof attestedFloorLiftQuarantineAnswerSchema>;

export interface AttestedFloorSnapshot {
  readonly cluster: string;
  readonly genesis: string;
  readonly highSeq: number;
  readonly highHash: string;
}

export interface AttestedFloorDoAdvanceRequest {
  readonly cluster: string;
  readonly endpointId: string;
  readonly genesis: string;
  readonly seq: number;
  readonly hash: string;
}

export interface AttestedFloorAdvanceRequest extends AttestedFloorDoAdvanceRequest {
  readonly caEvidence: string;
  readonly genesisEntry: string;
}

export interface AttestedFloorAdvanceAnswer {
  readonly outcome: AttestedFloorOutcome;
  readonly floor: AttestedFloorSnapshot;
  readonly quarantined: boolean;
  readonly quarantineReason: AttestedEquivocationReason | null;
}

export interface AttestedFloorReadAnswer {
  readonly floor: AttestedFloorSnapshot | null;
  readonly quarantined: boolean;
  readonly quarantineReason: AttestedEquivocationReason | null;
}

export interface AttestedFloorLiftQuarantineRequest {
  readonly genesis: string;
  readonly operator: string;
  readonly reason: string;
}

export interface AttestedFloorLiftQuarantineAnswer {
  readonly lifted: true;
  readonly auditId: string;
  readonly liftedAtMs: number;
  readonly clearedFloor: AttestedFloorSnapshot;
  readonly clearedQuarantineReason: AttestedEquivocationReason;
}

function checked<T>(schema: z.ZodType<T>, value: unknown): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw fromZod("invalid_document", parsed.error);
  return parsed.data;
}

export function attestedFloorSnapshotDtoOf(snapshot: AttestedFloorSnapshot): AttestedFloorSnapshotDto {
  return checked(attestedFloorSnapshotSchema, {
    cluster: snapshot.cluster,
    genesis: snapshot.genesis,
    high_seq: asBigint(snapshot.highSeq, "high_seq"),
    high_hash: snapshot.highHash,
  });
}

export function attestedFloorSnapshotOf(dto: AttestedFloorSnapshotDto): AttestedFloorSnapshot {
  return {
    cluster: dto.cluster,
    genesis: dto.genesis,
    highSeq: asNumber(dto.high_seq, "high_seq"),
    highHash: dto.high_hash,
  };
}

export function attestedFloorDoAdvanceDtoOf(input: AttestedFloorDoAdvanceRequest): AttestedFloorDoAdvanceDto {
  return checked(attestedFloorDoAdvanceSchema, {
    genesis: input.genesis,
    cluster: input.cluster,
    endpoint_id: input.endpointId,
    seq: asBigint(input.seq, "seq"),
    hash: input.hash,
  });
}

export function attestedFloorDoAdvanceOf(dto: AttestedFloorDoAdvanceDto): AttestedFloorDoAdvanceRequest {
  return {
    cluster: dto.cluster,
    endpointId: dto.endpoint_id,
    genesis: dto.genesis,
    seq: asNumber(dto.seq, "seq"),
    hash: dto.hash,
  };
}

export function attestedFloorAdvanceRequestDtoOf(input: AttestedFloorAdvanceRequest): AttestedFloorAdvanceRequestDto {
  return checked(attestedFloorAdvanceRequestSchema, {
    genesis: input.genesis,
    cluster: input.cluster,
    endpoint_id: input.endpointId,
    seq: asBigint(input.seq, "seq"),
    hash: input.hash,
    ca_evidence: input.caEvidence,
    genesis_entry: input.genesisEntry,
  });
}

export function attestedFloorAdvanceRequestOf(dto: AttestedFloorAdvanceRequestDto): AttestedFloorAdvanceRequest {
  return {
    cluster: dto.cluster,
    endpointId: dto.endpoint_id,
    genesis: dto.genesis,
    seq: asNumber(dto.seq, "seq"),
    hash: dto.hash,
    caEvidence: dto.ca_evidence,
    genesisEntry: dto.genesis_entry,
  };
}

export function attestedFloorAdvanceAnswerDtoOf(answer: AttestedFloorAdvanceAnswer): AttestedFloorAdvanceAnswerDto {
  return checked(attestedFloorAdvanceAnswerSchema, {
    outcome: answer.outcome,
    floor: attestedFloorSnapshotDtoOf(answer.floor),
    quarantined: answer.quarantined,
    quarantine_reason: answer.quarantineReason,
  });
}

export function attestedFloorAdvanceAnswerOf(dto: AttestedFloorAdvanceAnswerDto): AttestedFloorAdvanceAnswer {
  return {
    outcome: dto.outcome,
    floor: attestedFloorSnapshotOf(dto.floor),
    quarantined: dto.quarantined,
    quarantineReason: dto.quarantine_reason,
  };
}

export function attestedFloorReadRequestDtoOf(genesis: string): AttestedFloorReadRequestDto {
  return checked(attestedFloorReadRequestSchema, { genesis });
}

export function attestedFloorReadAnswerDtoOf(answer: AttestedFloorReadAnswer): AttestedFloorReadAnswerDto {
  return checked(attestedFloorReadAnswerSchema, {
    floor: answer.floor === null ? null : attestedFloorSnapshotDtoOf(answer.floor),
    quarantined: answer.quarantined,
    quarantine_reason: answer.quarantineReason,
  });
}

export function attestedFloorReadAnswerOf(dto: AttestedFloorReadAnswerDto): AttestedFloorReadAnswer {
  return {
    floor: dto.floor === null ? null : attestedFloorSnapshotOf(dto.floor),
    quarantined: dto.quarantined,
    quarantineReason: dto.quarantine_reason,
  };
}

export function attestedFloorLiftQuarantineRequestDtoOf(
  input: AttestedFloorLiftQuarantineRequest,
): AttestedFloorLiftQuarantineRequestDto {
  return checked(attestedFloorLiftQuarantineRequestSchema, {
    genesis: input.genesis,
    operator: input.operator,
    reason: input.reason,
  });
}

export function attestedFloorLiftQuarantineRequestOf(
  dto: AttestedFloorLiftQuarantineRequestDto,
): AttestedFloorLiftQuarantineRequest {
  return {
    genesis: dto.genesis,
    operator: dto.operator,
    reason: dto.reason,
  };
}

export function attestedFloorLiftQuarantineAnswerDtoOf(
  answer: AttestedFloorLiftQuarantineAnswer,
): AttestedFloorLiftQuarantineAnswerDto {
  return checked(attestedFloorLiftQuarantineAnswerSchema, {
    lifted: answer.lifted,
    audit_id: answer.auditId,
    lifted_at_ms: asBigint(answer.liftedAtMs, "lifted_at_ms"),
    cleared_floor: attestedFloorSnapshotDtoOf(answer.clearedFloor),
    cleared_quarantine_reason: answer.clearedQuarantineReason,
  });
}

export function attestedFloorLiftQuarantineAnswerOf(
  dto: AttestedFloorLiftQuarantineAnswerDto,
): AttestedFloorLiftQuarantineAnswer {
  return {
    lifted: dto.lifted,
    auditId: dto.audit_id,
    liftedAtMs: asNumber(dto.lifted_at_ms, "lifted_at_ms"),
    clearedFloor: attestedFloorSnapshotOf(dto.cleared_floor),
    clearedQuarantineReason: dto.cleared_quarantine_reason,
  };
}
