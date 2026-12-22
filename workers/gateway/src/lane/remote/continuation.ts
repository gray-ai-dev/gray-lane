import {
  CONTINUATION_ERRORS,
  continuationReferences,
  hashedReference,
  replyReferences,
  type BindReference,
  type PinResult,
  type Reference,
} from "@gray/continuation";
import type { Json } from "@gray/json";
import {
  BridgeWireError,
  CONTINUATION_PIN_MAX_TIMEOUT_MS,
  bridgeCall,
  continuationBindRequestDtoOf,
  continuationBoundOf,
  continuationPinOf,
  continuationPinRequestDtoOf,
  continuationTarget,
  type ContinuationBindReference,
} from "@gray/lane-wire";
import type { Protocol } from "@gray/protocol";
import { BridgeCallError, BridgeClient, type BridgeClientOptions } from "./client.ts";

/**
 * Where a lane VM that admits requests records which endpoint issued a Responses reply, and reads it back for the
 * request that continues it (the bridge ops `continuation.pin` and `continuation.bind`, @gray/lane-wire
 * continuation.ts).
 *
 * Each id is hashed here, inside the VM (`@gray/continuation` `hashedReference`), before the call: the bridge and its
 * store get `sha256:<hex>`, the workspace, the endpoint, the model, and optional opaque TEE-sealed continuation state
 * (ciphertext only, never plaintext ids, prompts, or answers).
 */
export interface LaneContinuation {
  /**
   * The endpoint the references `body` names are bound to, as @gray/continuation's `pinContinuation` answers the API
   * Worker: `pinned: null` for a request that continues nothing; `invalid_continuation_reference` (400) for a reference
   * of the wrong shape; `continuation_not_found` (404) for one never bound, expired or another workspace's;
   * `continuation_endpoint_conflict` (409) for two references of two endpoints; `continuation_lookup_unavailable` (503)
   * when the record gave no answer within `timeoutMs` (0 asks nothing). When sealed continuation blobs are present,
   * `sealed` carries the opaque ciphertext hits keyed by `(kind, referenceHash)`.
   */
  pin(input: { readonly workspace: string; readonly protocol: Protocol; readonly body: Json; readonly timeoutMs: number; readonly bridgeTimeoutMs?: number; readonly signal?: AbortSignal }): Promise<PinResult>;
  /**
   * Binds the references `reply` creates (or explicit `references`, with optional per-reference opaque `sealed`
   * ciphertext, `stateTtlMs`, and optional parent usage bounds `parentTokens` / `hasMedia`) to `endpoint`.
   * Best effort, as the API Worker's bind.
   */
  bind(input: {
    readonly workspace: string;
    readonly endpoint: string;
    readonly model: string;
    readonly reply: Json;
    readonly timeoutMs: number;
    readonly references?: readonly BindReference[];
    readonly stateTtlMs?: number;
    readonly parentTokens?: number;
    readonly hasMedia?: boolean;
    readonly contextFloor?: number;
  }): Promise<{ readonly bound: number; readonly failed: number; readonly conflicts?: number; readonly reason?: string }>;
}

function hashed(workspace: string, refs: readonly Reference[]): Promise<Reference[]> {
  return Promise.all(refs.map((ref) => hashedReference(workspace, ref)));
}

async function hashedBindRefs(workspace: string, refs: readonly BindReference[]): Promise<ContinuationBindReference[]> {
  return Promise.all(
    refs.map(async (ref) => {
      const h = await hashedReference(workspace, { kind: ref.kind, reference: ref.reference });
      return typeof ref.sealed === "string" && ref.sealed.length > 0 ? { ...h, sealed: ref.sealed } : h;
    }),
  );
}

const OPT_IN_PIN_KEYS: ReadonlySet<string> = new Set(["include_state_expiry", "include_parent_bounds", "include_parent_model", "include_context_floor", "timeout_ms"]);
const OPT_IN_BIND_KEYS: ReadonlySet<string> = new Set(["parent_tokens", "has_media", "context_floor", "include_conflicts"]);

/**
 * Extracts unrecognized top-level opt-in keys from a `400 bad_request` bridge error ONLY when every
 * reported unrecognized key belongs to `allowed`. Returns `null` on any other status, error code,
 * or unexpected unrecognized key so non-rollback 400s are never retried.
 */
function unrecognizedOptInKeys(error: unknown, allowed: ReadonlySet<string>): ReadonlySet<string> | null {
  if (
    !(error instanceof BridgeCallError) ||
    error.status !== 400 ||
    (error.bridgeCode !== "bad_request" && error.bridgeCode !== null) ||
    error.unrecognizedKeys === null ||
    error.unrecognizedKeys.length === 0
  ) {
    return null;
  }
  const found = new Set<string>();
  for (const key of error.unrecognizedKeys) {
    if (!allowed.has(key)) return null;
    found.add(key);
  }
  return found;
}

/** `LaneContinuation` over the bridge, signed with the lane's bridge key. */
export class RemoteContinuation extends BridgeClient implements LaneContinuation {
  readonly #now: () => number;

  constructor(options: BridgeClientOptions) {
    super(options);
    this.#now = options.now ?? (() => Date.now());
  }

  async pin(input: { readonly workspace: string; readonly protocol: Protocol; readonly body: Json; readonly timeoutMs: number; readonly bridgeTimeoutMs?: number; readonly signal?: AbortSignal }): Promise<PinResult> {
    if (input.protocol !== "open_ai_responses") return { ok: true, pinned: null };
    const refs = continuationReferences(input.body);
    if (refs === undefined) return { ok: false, error: CONTINUATION_ERRORS.invalidReference(), unanswered: [] };
    if (refs.length === 0) return { ok: true, pinned: null };
    const unavailable: PinResult = { ok: false, error: CONTINUATION_ERRORS.lookupUnavailable(), unanswered: [] };
    if (input.timeoutMs <= 0 || input.signal?.aborted === true) return unavailable;
    const deadline = this.#now() + input.timeoutMs;
    const wireTimeoutMs =
      input.bridgeTimeoutMs === undefined
        ? undefined
        : Math.max(1, Math.min(CONTINUATION_PIN_MAX_TIMEOUT_MS, Math.floor(input.bridgeTimeoutMs)));
    try {
      const hashedRefs = await hashed(input.workspace, refs);
      const signalOpt = input.signal === undefined ? {} : { signal: input.signal };
      const target = bridgeCall("continuation.pin", continuationTarget(input.workspace));
      let rawPin;
      try {
        rawPin = await this.call(
          "continuation.pin",
          target,
          continuationPinRequestDtoOf({
            workspaceId: input.workspace,
            references: hashedRefs,
            includeStateExpiry: true,
            includeParentBounds: true,
            includeContextFloor: true,
            includeParentModel: true,
            ...(wireTimeoutMs === undefined ? {} : { timeoutMs: wireTimeoutMs }),
          }),
          { timeoutMs: input.timeoutMs, ...signalOpt, readUnrecognizedKeysOn400: true },
        );
      } catch (error) {
        // An older or rolled-back bridge rejects opt-in keys (`include_state_expiry` / `include_parent_bounds` / `include_parent_model` / `timeout_ms`):
        // retry once stripping only the rejected opt-in keys within the remaining request budget.
        const rejected = unrecognizedOptInKeys(error, OPT_IN_PIN_KEYS);
        if (rejected === null) throw error;
        const remainingMs = deadline - this.#now();
        if (remainingMs <= 0 || Boolean(input.signal?.aborted)) throw error;
        const retryWireTimeoutMs =
          !rejected.has("timeout_ms") && wireTimeoutMs !== undefined
            ? Math.max(1, Math.min(wireTimeoutMs, Math.floor(remainingMs)))
            : undefined;
        rawPin = await this.call(
          "continuation.pin",
          target,
          continuationPinRequestDtoOf({
            workspaceId: input.workspace,
            references: hashedRefs,
            ...(!rejected.has("include_state_expiry") ? { includeStateExpiry: true } : {}),
            ...(!rejected.has("include_parent_bounds") ? { includeParentBounds: true } : {}),
            ...(!rejected.has("include_parent_model") ? { includeParentModel: true } : {}),
            ...(!rejected.has("include_context_floor") ? { includeContextFloor: true } : {}),
            ...(retryWireTimeoutMs === undefined ? {} : { timeoutMs: retryWireTimeoutMs }),
          }),
          { timeoutMs: remainingMs, ...signalOpt },
        );
      }
      const pin = continuationPinOf(rawPin);
      switch (pin.outcome) {
        case "pinned":
          return {
            ok: true,
            pinned: pin.endpointId,
            ...(pin.sealed !== undefined && pin.sealed.length > 0 ? { sealed: pin.sealed } : {}),
            ...(pin.parentModel === undefined ? {} : { parentModel: pin.parentModel }),
            ...(pin.parentTokens === undefined ? {} : { parentTokens: pin.parentTokens }),
            ...(pin.hasMedia === undefined ? {} : { hasMedia: pin.hasMedia }),
            ...(pin.contextFloor === undefined ? {} : { contextFloor: pin.contextFloor }),
          };
        case "missing":
          return { ok: false, error: CONTINUATION_ERRORS.notFound(), unanswered: [] };
        case "conflict":
          return { ok: false, error: CONTINUATION_ERRORS.endpointConflict(), unanswered: [] };
        case "too_large":
          return { ok: false, error: CONTINUATION_ERRORS.stateTooLarge(), unanswered: [] };
        case "unavailable":
          return unavailable;
      }
    } catch {
      // A bridge that did not answer, or answered no document of the op: no answer, never a route chosen without one.
      return unavailable;
    }
  }

  async bind(input: {
    readonly workspace: string;
    readonly endpoint: string;
    readonly model: string;
    readonly reply: Json;
    readonly timeoutMs: number;
    readonly references?: readonly BindReference[];
    readonly stateTtlMs?: number;
    readonly parentTokens?: number;
    readonly hasMedia?: boolean;
    readonly contextFloor?: number;
  }): Promise<{ readonly bound: number; readonly failed: number; readonly conflicts?: number; readonly reason?: string }> {
    const refs: readonly BindReference[] = input.references ?? replyReferences(input.reply);
    if (refs.length === 0) return { bound: 0, failed: 0 };
    if (input.timeoutMs <= 0) return { bound: 0, failed: refs.length, reason: "budget_exhausted" };
    const deadline = this.#now() + input.timeoutMs;
    try {
      const hashedRefs = await hashedBindRefs(input.workspace, refs);
      const target = bridgeCall("continuation.bind", continuationTarget(input.workspace));
      const baseFields = {
        workspaceId: input.workspace,
        endpointId: input.endpoint,
        model: input.model,
        references: hashedRefs,
        ...(input.stateTtlMs === undefined ? {} : { stateTtlMs: input.stateTtlMs }),
      };
      let rawBound;
      try {
        const request = continuationBindRequestDtoOf({
          ...baseFields,
          includeConflicts: true,
          ...(input.parentTokens === undefined ? {} : { parentTokens: input.parentTokens }),
          ...(input.hasMedia === undefined ? {} : { hasMedia: input.hasMedia }),
          ...(input.contextFloor === undefined ? {} : { contextFloor: input.contextFloor }),
        });
        rawBound = await this.call("continuation.bind", target, request, {
          timeoutMs: input.timeoutMs,
          readUnrecognizedKeysOn400: true,
        });
      } catch (error) {
        // An older or rolled-back bridge rejects `include_conflicts` / `parent_tokens` / `has_media` / `context_floor`:
        // retry once without only the keys it rejected, within the remaining budget, so bindings are never dropped and
        // a bridge that predates one key still keeps the rest.
        const rejected = unrecognizedOptInKeys(error, OPT_IN_BIND_KEYS);
        if (rejected === null) throw error;
        const remainingMs = deadline - this.#now();
        if (remainingMs <= 0) throw error;
        const retry = continuationBindRequestDtoOf({
          ...baseFields,
          ...(!rejected.has("include_conflicts") ? { includeConflicts: true } : {}),
          ...(input.parentTokens === undefined || rejected.has("parent_tokens") ? {} : { parentTokens: input.parentTokens }),
          ...(input.hasMedia === undefined || rejected.has("has_media") ? {} : { hasMedia: input.hasMedia }),
          ...(input.contextFloor === undefined || rejected.has("context_floor") ? {} : { contextFloor: input.contextFloor }),
        });
        rawBound = await this.call("continuation.bind", target, retry, {
          timeoutMs: remainingMs,
        });
      }
      const result = continuationBoundOf(rawBound);
      if (result.failed > 0) {
        const reason = result.conflicts !== undefined && result.conflicts > 0 && result.failed === result.conflicts ? "bind_conflict" : "bridge_partial_failure";
        return { ...result, reason };
      }
      return result;
    } catch (error) {
      return { bound: 0, failed: refs.length, reason: bindFailureReason(error) };
    }
  }
}

/** Structured, low-cardinality failure reason for `lane_continuation_unbound` logs and retry decisions. */
function bindFailureReason(error: unknown): string {
  if (error instanceof BridgeCallError) {
    if (error.code === "bridge_timeout") return "bridge_timeout";
    if (error.bridgeCode !== null) return `bridge_${error.bridgeCode}`;
    if (error.status !== null) return `http_${error.status}`;
    return "bridge_transport";
  }
  if (error instanceof BridgeWireError) return "bridge_wire_invalid";
  return "bind_error";
}

/** The lane's record of which endpoint issued a reply, over the bridge. */
export function remoteContinuation(options: BridgeClientOptions): LaneContinuation {
  return new RemoteContinuation(options);
}
