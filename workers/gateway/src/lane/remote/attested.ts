import {
  BridgeWireError,
  GPU_COLLATERAL_TARGET,
  LANE_BACKGROUND_CALL_MS,
  LANE_BRIDGE_CALL_MS,
  SESSIONS_TARGET,
  attestedFloorAdvanceAnswerOf,
  attestedFloorAdvanceAnswerSchema,
  attestedFloorAdvanceRequestDtoOf,
  attestedFloorReadAnswerOf,
  attestedFloorReadAnswerSchema,
  attestedFloorReadRequestDtoOf,
  attestedUpstreamTarget,
  attestGpuCollateralAnswerSchema,
  bridgeCall,
  gpuCollateralOf,
  parseWith,
  sessionsGetAnswerSchema,
  sessionsGetRequestDtoOf,
  sessionsPutAnswerSchema,
  EVIDENCE_TARGET,
  evidenceGetAnswerSchema,
  evidencePiecesGetRequestDtoOf,
  evidencePiecesOf,
  evidencePutAnswerSchema,
  evidencePutRequestDtoOf,
  evidenceRecordGetRequestDtoOf,
  type EvidencePutOutcome,
  sessionsPutRequestDtoOf,
  type AttestedFloorAdvanceAnswer,
  type AttestedFloorAdvanceRequest,
  type AttestedFloorReadAnswer,
  type AttestGpuCollateralRequestDto,
  type GpuCollateralItems,
  type SessionPutOutcome,
} from "@gray/lane-wire";
import { BridgeClient, type BridgeClientOptions } from "./client.ts";

/**
 * The entry's attested-upstream bridge client (`attested.floor_advance`, `attested.allowlist_advance`,
 * `attested.floor_read`, `sessions.put`, `sessions.get`, `attest.gpu_collateral`, `evidence.put`, `evidence.get`;
 * `@gray/lane-wire` `attested-floor.ts`, `attested-sessions.ts`, `gpu-collateral.ts` and `fides-evidence.ts`).
 *
 * Every failure (transport error, timeout, non-2xx status, or off-schema response) throws as every
 * bridge call does (`client.ts`); callers decide how to handle retries and fail-closed admission.
 */

/**
 * Per-call bound for `attested.floor_advance` (20,000 ms), sitting above the bridge's 18,000 ms
 * `LANE_VAULT_SHARE_BUDGET_MS` checkpoint verification budget so the bridge answers `upstream_timeout`
 * before the entry gives up.
 */
export const ATTESTED_FLOOR_ADVANCE_CALL_MS = LANE_BRIDGE_CALL_MS;

/** Per-call bound for `attested.floor_read`, `sessions.put`, and `sessions.get` (15,000 ms). */
export const ATTESTED_READ_CALL_MS = LANE_BACKGROUND_CALL_MS;

function boundedTimeout(timeoutMs: number | undefined, fallbackMs: number): number {
  if (timeoutMs === undefined) return fallbackMs;
  return Number.isFinite(timeoutMs) ? Math.max(1, Math.trunc(timeoutMs)) : fallbackMs;
}

export class RemoteAttestedBridge extends BridgeClient {
  readonly #floorAdvanceTimeoutMs: number;
  readonly #readTimeoutMs: number;

  constructor(options: BridgeClientOptions) {
    super({ timeoutMs: ATTESTED_FLOOR_ADVANCE_CALL_MS, ...options });
    this.#floorAdvanceTimeoutMs = options.timeoutMs ?? ATTESTED_FLOOR_ADVANCE_CALL_MS;
    this.#readTimeoutMs = options.timeoutMs ?? ATTESTED_READ_CALL_MS;
  }

  async floorAdvance(
    req: AttestedFloorAdvanceRequest,
    timeoutMs: number = this.#floorAdvanceTimeoutMs,
  ): Promise<AttestedFloorAdvanceAnswer> {
    const target = attestedUpstreamTarget(req.genesis);
    const raw = await this.call(
      "attested.floor_advance",
      bridgeCall("attested.floor_advance", target),
      attestedFloorAdvanceRequestDtoOf(req),
      { timeoutMs: boundedTimeout(timeoutMs, this.#floorAdvanceTimeoutMs) },
    );
    const dto = parseWith("invalid_document", attestedFloorAdvanceAnswerSchema, raw);
    return attestedFloorAdvanceAnswerOf(dto);
  }

  /**
   * `attested.allowlist_advance`: the floor of a `fides-cvm/v1` anchor (`genesis` is its floor key, `fidesFloorKey`),
   * moved by an owner-signed allowlist the bridge verifies against the anchor. The answer has `floor_advance`'s shape.
   */
  async allowlistAdvance(
    req: { readonly genesis: string; readonly endpointId: string; readonly allowlist: string },
    timeoutMs: number = this.#floorAdvanceTimeoutMs,
  ): Promise<AttestedFloorAdvanceAnswer> {
    const raw = await this.call(
      "attested.allowlist_advance",
      bridgeCall("attested.allowlist_advance", attestedUpstreamTarget(req.genesis)),
      { genesis: req.genesis, endpoint_id: req.endpointId, allowlist: req.allowlist },
      { timeoutMs: boundedTimeout(timeoutMs, this.#floorAdvanceTimeoutMs) },
    );
    const dto = parseWith("invalid_document", attestedFloorAdvanceAnswerSchema, raw);
    return attestedFloorAdvanceAnswerOf(dto);
  }

  /**
   * `attest.gpu_collateral`: NVIDIA's RIMs and OCSP answers for the GPUs of a `fides-cvm/v1` machine, held to the
   * request (`gpuCollateralOf`): an answer out of order, short or naming another item throws. What it delivers is still
   * unverified; `verifyFidesNode` checks every item under NVIDIA's pinned root.
   */
  async gpuCollateral(req: AttestGpuCollateralRequestDto, timeoutMs: number = this.#readTimeoutMs): Promise<GpuCollateralItems> {
    const raw = await this.call(
      "attest.gpu_collateral",
      bridgeCall("attest.gpu_collateral", GPU_COLLATERAL_TARGET),
      req,
      { timeoutMs: boundedTimeout(timeoutMs, this.#readTimeoutMs) },
    );
    const dto = parseWith("invalid_document", attestGpuCollateralAnswerSchema, raw);
    const items = gpuCollateralOf(req, dto);
    if (items === null) throw new BridgeWireError("invalid_document", null, "attest.gpu_collateral answer does not match its request");
    return items;
  }

  async floorRead(
    genesis: string,
    timeoutMs: number = this.#readTimeoutMs,
  ): Promise<AttestedFloorReadAnswer> {
    const target = attestedUpstreamTarget(genesis);
    const raw = await this.call(
      "attested.floor_read",
      bridgeCall("attested.floor_read", target),
      attestedFloorReadRequestDtoOf(genesis),
      { timeoutMs: boundedTimeout(timeoutMs, this.#readTimeoutMs) },
    );
    const dto = parseWith("invalid_document", attestedFloorReadAnswerSchema, raw);
    return attestedFloorReadAnswerOf(dto);
  }

  async sessionsPut(
    sessionId: string,
    document: string,
    timeoutMs: number = this.#readTimeoutMs,
  ): Promise<{ readonly outcome: SessionPutOutcome; readonly sessionId: string }> {
    const raw = await this.call(
      "sessions.put",
      bridgeCall("sessions.put", SESSIONS_TARGET),
      sessionsPutRequestDtoOf({ sessionId, document }),
      { timeoutMs: boundedTimeout(timeoutMs, this.#readTimeoutMs) },
    );
    const dto = parseWith("invalid_document", sessionsPutAnswerSchema, raw);
    if (dto.session_id !== sessionId) {
      throw new BridgeWireError("invalid_document", "session_id", "sessions.put answer session_id does not match request");
    }
    return { outcome: dto.outcome, sessionId: dto.session_id };
  }

  /** `evidence.put`: a fides session's record and exactly the pieces it names (lane-wire fides-evidence.ts). */
  async evidencePut(
    input: { readonly sessionId: string; readonly record: string; readonly pieces: ReadonlyMap<string, Uint8Array> },
    timeoutMs: number = this.#readTimeoutMs,
  ): Promise<{ readonly outcome: EvidencePutOutcome; readonly sessionId: string }> {
    const raw = await this.call("evidence.put", bridgeCall("evidence.put", EVIDENCE_TARGET), evidencePutRequestDtoOf(input), {
      timeoutMs: boundedTimeout(timeoutMs, this.#readTimeoutMs),
    });
    const dto = parseWith("invalid_document", evidencePutAnswerSchema, raw);
    if (dto.session_id !== input.sessionId) throw new BridgeWireError("invalid_document", "session_id", "evidence.put answer session_id does not match request");
    return { outcome: dto.outcome, sessionId: dto.session_id };
  }

  /** `evidence.get` of one session's record: its text, or null when the bridge keeps none. */
  async evidenceRecord(sessionId: string, timeoutMs: number = this.#readTimeoutMs): Promise<string | null> {
    const raw = await this.call("evidence.get", bridgeCall("evidence.get", EVIDENCE_TARGET), evidenceRecordGetRequestDtoOf(sessionId), {
      timeoutMs: boundedTimeout(timeoutMs, this.#readTimeoutMs),
    });
    const dto = parseWith("invalid_document", evidenceGetAnswerSchema, raw);
    if (!("session_id" in dto) || dto.session_id !== sessionId) throw new BridgeWireError("invalid_document", "session_id", "evidence.get answer is not this session's record");
    return dto.record;
  }

  /** `evidence.get` of 1 to 4 pieces: their bytes by digest; a piece the bridge does not keep is absent. */
  async evidencePieces(sha256s: readonly string[], timeoutMs: number = this.#readTimeoutMs): Promise<ReadonlyMap<string, Uint8Array>> {
    const raw = await this.call("evidence.get", bridgeCall("evidence.get", EVIDENCE_TARGET), evidencePiecesGetRequestDtoOf(sha256s), {
      timeoutMs: boundedTimeout(timeoutMs, this.#readTimeoutMs),
    });
    const pieces = evidencePiecesOf(parseWith("invalid_document", evidenceGetAnswerSchema, raw));
    for (const sha256 of pieces.keys()) {
      if (!sha256s.includes(sha256)) throw new BridgeWireError("invalid_document", "pieces", "evidence.get answered a piece it was not asked for");
    }
    return pieces;
  }

  async sessionsGet(
    sessionId: string,
    timeoutMs: number = this.#readTimeoutMs,
  ): Promise<string | null> {
    const raw = await this.call(
      "sessions.get",
      bridgeCall("sessions.get", SESSIONS_TARGET),
      sessionsGetRequestDtoOf(sessionId),
      { timeoutMs: boundedTimeout(timeoutMs, this.#readTimeoutMs) },
    );
    const dto = parseWith("invalid_document", sessionsGetAnswerSchema, raw);
    if (dto.session_id !== sessionId) {
      throw new BridgeWireError("invalid_document", "session_id", "sessions.get answer session_id does not match request");
    }
    return dto.document;
  }
}

/** Constructs an attested-upstream bridge client over `options`. */
export function remoteAttestedBridge(options: BridgeClientOptions): RemoteAttestedBridge {
  return new RemoteAttestedBridge(options);
}
