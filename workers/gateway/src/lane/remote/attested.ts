import {
  BridgeWireError,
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
  bridgeCall,
  parseWith,
  sessionsGetAnswerSchema,
  sessionsGetRequestDtoOf,
  sessionsPutAnswerSchema,
  sessionsPutRequestDtoOf,
  type AttestedFloorAdvanceAnswer,
  type AttestedFloorAdvanceRequest,
  type AttestedFloorReadAnswer,
  type SessionPutOutcome,
} from "@gray/lane-wire";
import { BridgeClient, type BridgeClientOptions } from "./client.ts";

/**
 * The entry's attested-upstream bridge client (`attested.floor_advance`, `attested.floor_read`,
 * `sessions.put`, `sessions.get`; `@gray/lane-wire` `attested-floor.ts` and `attested-sessions.ts`).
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
