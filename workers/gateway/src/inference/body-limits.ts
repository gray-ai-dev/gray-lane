/**
 * Whether a request's body fits where an attempt would send it (`InferenceRun`, inference.ts): the request's own limit,
 * a stack relay's and its VM's, the peer hop's bytes, and the body a confidential-lane relay is forwarded or translated.
 */
import { emitStructuredLog } from "@gray/config/wide-log";
import { ApiError } from "@gray/errors";
import { type Json, get, isObject, readSerdeBytes } from "@gray/json";
import { requestLimit } from "@gray/limits";
import type { BodyLayout, Protocol, ScrubSpan } from "@gray/protocol";
import { bodyTooLarge } from "../body.ts";
import { priorityRouteKind } from "../money.ts";
import type { Route } from "../routes.ts";
import type { RouteRecord } from "../snapshot.ts";
import { toolIdIsolate } from "../tool-ids.ts";
import { heldBody, storedBody, type BodyEdits } from "../upstream.ts";
import { fidesForward } from "../lane/fides-forward.ts";
import { fidesRefused, forwardedBody, type FidesTarget, type Forwarded } from "../lane/hooks.ts";
import type { TranslatedApi } from "@gray/attest";
import { planRewrites } from "../lane/plan.ts";
import { ExpandedBodyTooLargeError, type ExpandZeroRetentionResult } from "../lane/responses-continuation.ts";
import { GRAY_LANE_TRANSLATION_V10, GRAY_LANE_TRANSLATION_V10_ID, type GrayRewriteOp, type LaneProtocol, applyDeclaredChanges, checkOfficialUpstream, translatedForwarded, translationPolicyForRequest } from "@gray/lane";
import { LANE_POLICY_BODY_MAX_BYTES, overStackBody, STACK_BODY_MAX_BYTES, STACK_OVER_LIMIT_SKIP, VM_BODY_LIMIT_SOURCE } from "../lane/body-limits.ts";
import type { Dispatch, Prepared } from "./types.ts";
import { laneVendor, relayOf } from "./attempt-pure.ts";
import { laneVmBodyLimit, laneZdrExpansionFor } from "./zdr.ts";
import { entryPeers, laneEndpointRoute, stackRoute } from "./stack-routes.ts";
import { type StackPeerRun, eligiblePeersForBody, maxPeerBodyLimit, peerHopBody } from "./stack-peer.ts";
import { laneAppendsFor, laneCodexRoute, laneStoreOffRoute } from "./lane-attempt.ts";
import { overlayFor } from "./attempt.ts";
import { heavyTurn } from "./heavy-step.ts";
import { spoolOpener } from "./request-body.ts";

/** What body-limits.ts needs of the run beyond its state: the steps of other sections it calls. */
export interface BodyLimitsRun extends StackPeerRun {}

const leftUncomposed = (): Forwarded => ({ ok: false, error: new ApiError(499, "client_cancelled") });

/** `compose`, whose wait for its turn ends when the client leaves or the time for an answer is over: the request holds credit by now. */
async function composedBy<T>(run: BodyLimitsRun, answerDeadline: number, compose: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const controller = new AbortController();
  const { clock, timers } = run.deps;
  const over = (): void => controller.abort();
  const left = Math.max(0, answerDeadline - clock());
  const timer = timers === undefined ? setTimeout(over, left) : timers.setTimeout(over, left);
  const unsubscribe = run.presence.onLeave(over);
  try {
    return await compose(controller.signal);
  } finally {
    unsubscribe();
    if (timers === undefined) clearTimeout(timer as ReturnType<typeof setTimeout>);
    else timers.clearTimeout(timer);
  }
}

/**
 * Whether an attempt at `candidate` would be sent a body past its API's request limit, the originals
 * of the client's tool-call handles in it (`Attempts::admits`), measured on the bytes it is made of.
 */
export async function overRequestLimit(run: BodyLimitsRun, o: Dispatch, prepared: Prepared, candidate: Route, answerDeadline: number): Promise<boolean> {
  // A lane route forwards the bytes its declared ops and the relay's appends make (design v2 §C.7,
  // M4): the client's body is never sent as it is, so the length checked is that body's. The bytes
  // are the same object `send` sends, out of the one cache, so the check and the Content-Length
  // cannot disagree.
  // A stack relay's container is sent the client's own bytes (S23), or their zero-retention expansion, which
  // admission did not measure (GL-29).
  if (stackRoute(run, candidate.record)) return overStackLimit(run, candidate.record, o, prepared.protocol);
  // WASM relay-policy hard 4 MiB ceiling: skip sealed-credential `lane_relay` routes before
  // composing forwarded bytes or invoking synchronous `wasmi`, allowing failover to direct/endpoint
  // or compatible 32 MiB stack routes.
  if (run.lane !== null && candidate.record.auth === "lane_relay") {
    const received = run.laneRelays.laneReceived;
    if (received !== null && received.length > LANE_POLICY_BODY_MAX_BYTES) {
      overVmLimit(run, prepared.protocol, LANE_POLICY_BODY_MAX_BYTES, received.length);
      return true;
    }
  }
  const laneForwards = run.lane === null || (candidate.record.auth !== "lane_relay" && !laneEndpointRoute(run, candidate.record)) ? null : await composedBy(run, answerDeadline, (signal) => laneForwardedFor(run, candidate, prepared, o, undefined, signal));
  if (laneForwards !== null) {
    if (!laneForwards.ok) {
      if (laneForwards.error.code !== "request_body_limit") return false;
      run.zdr.bodyLimitRefusal = laneForwards.error;
      return true;
    }
    // What the route is sent goes through Gray's confidential VM and its egress (up to the lane raw cap;
    // sealed-credential `lane_relay` routes are additionally capped at WASM policy's 4 MiB ceiling).
    const rawCap = laneVmBodyLimit(run, prepared.protocol);
    const cap = candidate.record.auth === "lane_relay" ? Math.min(rawCap, LANE_POLICY_BODY_MAX_BYTES) : rawCap;
    if (laneForwards.bytes.length <= cap) return false;
    overVmLimit(run, prepared.protocol, cap, laneForwards.bytes.length);
    return true;
  }
  const ids = run.facts.toolIds;
  if (ids === null || ids.keys === null || ids.resolution.resolved.size === 0) return false;
  const master = await run.deps.master();
  if (master === null) return false;
  const issuer = await (run.deps.toolIds ?? toolIdIsolate).issuer(ids.keys, candidate.record, master);
  if (!ids.restores(issuer, prepared.protocol)) return false;
  const overlay = overlayFor(run, o, prepared, candidate.record);
  const change = bodyEdits(prepared.removals, ids.forAttempt(issuer, prepared.protocol));
  const length = run.facts.translation === null && o.body.tier === "C" ? storedBody(spoolOpener(run, o.body), o.body.length, o.parsed.layout!, overlay, change).length : heldBody(prepared.body!, prepared.layout, overlay, undefined, change).length;
  return length > Number(requestLimit(prepared.protocol));
}

/**
 * Whether a stack route would be sent a body past the lane's 4 MiB (relay standard v1.7 section 4): the client's
 * bytes, or their zero-retention expansion for the route. `stackPlan` refuses the same body; this passes the route
 * over before it takes a permit, as too small for the body.
 */
export function overStackLimit(run: BodyLimitsRun, route: RouteRecord, o: Dispatch, protocol: Protocol): boolean {
  const received = run.laneRelays.laneReceived;
  if (received === null) return false;
  const relayId = route.lane?.relayId ?? null;
  const usable = relayId === null ? [] : (entryPeers(run)?.registry.usable(relayId) ?? []);
  const peerMax = maxPeerBodyLimit(usable);
  let expansion: ExpandZeroRetentionResult | null;
  try {
    expansion = laneZdrExpansionFor(run, route, o.parsed.value, peerMax);
  } catch (error) {
    if (!(error instanceof ExpandedBodyTooLargeError)) throw error;
    overVmLimit(run, protocol, error.limitBytes);
    return true;
  }
  const baseBytes = expansion?.changed ? expansion.expandedBytes : received;
  // The hop is composed (and cached for the attempt) only for a base that fits at least one usable peer.
  const hopLen = overStackBody(baseBytes.length, null, peerMax)
    ? null
    : (peerHopBytes(run, route, baseBytes, o.parsed.value, expansion?.changed ? null : o.parsed.layout)?.length ?? null);
  const fits = usable.length === 0 ? !overStackBody(baseBytes.length, hopLen, STACK_BODY_MAX_BYTES) : eligiblePeersForBody(usable, baseBytes.length, hopLen).length > 0;
  if (fits) return false;
  overVmLimit(run, protocol, peerMax, Math.max(baseBytes.length, hopLen ?? 0));
  return true;
}

/**
 * On an entry, the bytes its hop to `route`'s stack VM would carry for `baseBytes` (`peerHopBody`, out of its cache, so
 * the attempt sends what admission measured); null on a stack VM, or for a route `stackPlan` passes over for another
 * reason (no official upstream, a protocol the hop does not serve, ops that do not apply).
 */
export function peerHopBytes(run: BodyLimitsRun, route: RouteRecord, baseBytes: Uint8Array, value: Json, layout?: BodyLayout | null): Uint8Array | null {
  const lane = route.lane;
  if (entryPeers(run) === null || lane === undefined || lane === null) return null;
  const official = checkOfficialUpstream(route.url);
  const protocol = route.protocol;
  if (!official.ok || (protocol !== "anthropic_messages" && protocol !== "open_ai_chat" && protocol !== "open_ai_responses")) return null;
  return peerHopBody(run, protocol, lane.relayId, laneVendor(official.vendor), baseBytes, value, layout)?.bytes ?? null;
}

/**
 * Notes the 413 of a route the body is too large for in Gray's confidential VM (`limitBytes`), and gives the label
 * the route is passed over with: `request_body_limit`, which the request stops with when no other route is left.
 */
export function overVmLimit(run: BodyLimitsRun, protocol: Protocol, limitBytes: number, actualBytes?: number): typeof STACK_OVER_LIMIT_SKIP {
  run.zdr.bodyLimitRefusal = bodyTooLarge(protocol, limitBytes, VM_BODY_LIMIT_SOURCE, actualBytes);
  return STACK_OVER_LIMIT_SKIP;
}

/**
 * The bytes a lane attempt at `route` forwards, cached per `(relayId, appends)` across the request's
 * retries (design v2 §C.7, B5, M4). The appends are the relay's policy decision for this request;
 * a relay whose policy has not been asked yet (a candidate `otherOperator` is weighing) is composed
 * with no appends, which is the only body that can be composed before its module ran, and the
 * check is repeated once it did (`send` uses the refined cache entry).
 *
 * A refusal is Gray's own (a duplicate-key body, a `stream_options` that is not an object): the
 * route is passed over and the request ends with that error when no route is left, never sent.
 *
 * A body not composed yet waits for its turn (heavy-step.ts), which for an ordinary attempt is before the attempt starts:
 * `overRequestLimit` weighs it first, and `send` finds it composed. Once `signal` (the client's, or the attempt's) is
 * aborted nothing is composed, and the refusal is `client_cancelled`: the caller's own look at the signal ends it.
 */
export async function laneForwardedFor(run: BodyLimitsRun, route: Route, prepared: Prepared, o: Dispatch, fides?: FidesTarget, signal?: AbortSignal): Promise<Forwarded | null> {
  const relayId = relayOf(route);
  const received = run.laneRelays.laneReceived;
  const decisions = run.laneRelays.laneDecisions;
  // An entry's endpoint route forwards Gray's declared ops alone (docs/design/lane-provider-routes.md section 5): it has
  // no relay and so no appends, and its receipt describes the bytes as for a relay's.
  const endpoint = route.record.auth !== "lane_relay";
  if ((relayId === null && !endpoint) || received === null || decisions === null) return null;
  // A fides upstream speaks Chat alone (send.ts passes any other body over before it gets here). Whether a translated
  // request may take it was the decision table's to say, in openAttempt.
  if (fides !== undefined && prepared.protocol !== "open_ai_chat") return { ok: false, error: fidesRefused("not_chat") };
  // A translated request (`entryRules`: endpoint routes alone) forwards the declared translation of the client's bytes.
  if (run.facts.translation !== null) return endpoint ? await laneTranslatedFor(run, route, received, o, fides, signal) : null;
  // A Gemini body goes as it came: the rewrite policy declares no Gemini op, and the request is refused at admission
  // when Gray would have to write its cap (`geminiCapRequired`). Its model is in the URL, never in the body.
  if (endpoint && prepared.protocol === "gemini") return { ok: true, bytes: received, events: [], applied: [] };
  const stripServiceTier = priorityRouteKind(route.record, run.settlement.pricingFeatures.serviceTier) === "dedicated_tier";
  const plan = planRewrites(decisions, route.record.upstreamModel, laneCodexRoute(run, route.record), laneStoreOffRoute(run, route.record), stripServiceTier);
  let expansion: ExpandZeroRetentionResult | null;
  try {
    expansion = laneZdrExpansionFor(run, route.record, o.parsed.value);
  } catch (error) {
    if (error instanceof ExpandedBodyTooLargeError) {
      return { ok: false, error: bodyTooLarge(prepared.protocol, error.limitBytes, VM_BODY_LIMIT_SOURCE) };
    }
    throw error;
  }
  const baseBytes = expansion?.changed ? expansion.expandedBytes : received;
  const bodyTag = expansion?.changed ? expansion.expandedBodySha256 : "";
  const appends = relayId === null ? [] : await laneAppendsFor(run, relayId, prepared.protocol, o, bodyTag);
  // F2 hooks-2: the key carries the route's upstream model too. Two models (a customer's fallback
  // list) or two endpoints of one relay (D13) with the same client cap and the same appends would
  // otherwise reuse the first route's composed bytes, so the vendor would be sent one model while
  // the scheduler and the receipt name another. The appends' full text, not its length, names them.
  // D129: and whether the route is the Codex backend or enforces `store: false`, so routes with
  // distinct zero-retention rewrites never share composed bytes.
  // A fides attempt's bytes carry its route's salt: its key names the route and the scope's upstream and workspace.
  const fidesKey = fidesCacheKey(fides);
  const key = `${fidesKey}${relayId ?? "\u0001endpoint"}\u0000${route.record.upstreamModel}\u0000${plan.codex ? "codex" : ""}\u0000${plan.storeOff ? "store_off" : ""}\u0000${plan.stripServiceTier === true ? "strip_service_tier" : ""}\u0000${plan.cap === null ? "" : `${plan.cap.field}=${plan.cap.value}`}\u0000${expansion?.changed ? expansion.expandedBodySha256 : ""}\u0000${appends.map((a) => `${a.templateId}:${a.position}:${a.text}`).join("\u0001")}`;
  let forwarded = run.laneRelays.laneForwarded.get(key);
  if (forwarded === undefined) {
    if (!(await heavyTurn(run, "compose", signal))) return leftUncomposed();
    const composed = forwardedBody(baseBytes, prepared.protocol, plan, appends, expansion?.changed ? null : o.parsed.layout, fides);
    forwarded =
      composed.ok && expansion?.changed
        ? {
            ...composed,
            continuationExpanded: {
              previousResponseIdExpanded: expansion.previousResponseIdExpanded,
              itemReferencesExpanded: BigInt(expansion.itemReferencesExpanded),
              includeEncryptedReasoningAdded: expansion.includeEncryptedReasoningAdded,
              expandedBodySha256: expansion.expandedBodySha256,
            },
          }
        : composed;
    run.laneRelays.laneForwarded.set(key, forwarded);
  }
  return forwarded;
}

/**
 * The bytes a translated request forwards to an endpoint route at the entry, and the events that declare them
 * (docs/design/lane-provider-routes.md section 10; @gray/lane `translatedForwarded`, the function a verifier replays):
 * the client's bytes without the members the gateway took out of them (`remove_member /models`, `/provider`,
 * gray-lane-rewrites-v1), translated from the client's API to the route's with the cap Gray wrote, then the route's
 * upstream model (`set_member /model`, in the translation's own policy selected by `translationPolicyForRequest` from
 * the client's API, the route's and the client's body: `gray-lane-translation-v5` for requests only v5 translates (a
 * Responses live `web_search`, a Messages `context_management`, a Gemini `functionResponse.parts`, tool result images
 * sent to Chat or Gemini), `gray-lane-translation-v4` for Gemini requests with `role: "model"` `functionResponse`-only
 * turns and Responses Codex tool shapes, `gray-lane-translation-v3` for Responses requests with top-level
 * `client_metadata`, and `gray-lane-translation-v2` for every other translated request; a Gemini route names its
 * model in its URL). The
 * receipt names that translation. The bytes must
 * be the translated body this request was inspected, priced and held for (`Translation.body`) with the same model:
 * otherwise the receipt could not prove what was sent, and the attempt is refused, never sent. Cached per upstream
 * model.
 *
 * To a `fides-cvm/v1` upstream the translation is always declared as `gray-lane-translation-v10`, whose policy alone
 * allows the workspace's salt on the translated body, and the salt goes in last, as on a native one (`fidesForward`).
 *
 * A large body takes three turns (heavy-step.ts): choosing the translation, the replay, and Gray's own bytes with the
 * comparison. Between them only bytes are held, no parsed body, and one that began goes before those that did not.
 */
export async function laneTranslatedFor(run: BodyLimitsRun, route: Route, received: Uint8Array, o: Dispatch, fides?: FidesTarget, signal?: AbortSignal): Promise<Forwarded> {
  const t = run.facts.translation!;
  const model = route.record.upstreamModel;
  const expansion = run.zdr.laneTranslatedExpansion;
  const baseBytes = expansion?.changed ? expansion.expandedBytes : received;
  const key = `${fidesCacheKey(fides)}\u0002translated\u0000${t.upstream}\u0000${run.facts.translationCap ?? ""}\u0000${model}\u0000${expansion?.changed ? expansion.expandedBodySha256 : ""}`;
  const cached = run.laneRelays.laneForwarded.get(key);
  if (cached !== undefined) return cached;
  if (!(await heavyTurn(run, "compose", signal))) return leftUncomposed();
  const chosen = translationChosen(run, t, baseBytes, o, fides !== undefined);
  if (chosen === null) return { ok: false, error: new ApiError(400, "invalid_json") };
  const { before, id: translationId, policy: translationPolicy } = chosen;
  const named: GrayRewriteOp[] = t.upstream === "gemini" ? [] : [{ op: Object.hasOwn(t.body, "model") ? "set_member" : "insert_member", path: "/model", value: model }];
  const forward = fides === undefined ? null : fidesForward({ protocol: t.upstream, routeId: fides.routeId, body: t.body, ops: named, scope: fides.scope });
  if (forward !== null && !forward.ok) return { ok: false, error: fidesRefused(forward.reason) };
  const after = forward === null ? named : forward.ops;
  const spec = { endpoint: run.path, from: t.client as TranslatedApi, to: t.upstream as TranslatedApi, declaredIn: translationId, ...(run.facts.translationCap === null ? {} : { outputCap: run.facts.translationCap }) };
  if (!(await heavyTurn(run, "compose", signal, true))) return leftUncomposed();
  const replayed = replayedBy(translatedForwarded(baseBytes, spec, before, after, t.dropped));
  if (!(await heavyTurn(run, "compose", signal, true))) return leftUncomposed();
  const own = after.length === 0 ? { ok: true as const, forwarded: t.upstreamBytes() } : applyDeclaredChanges(t.upstreamBytes(), t.upstream as LaneProtocol, { grayOps: after, appends: [], policy: translationPolicy });
  let forwarded: Forwarded;
  if (replayed.ok && own.ok && bytesEqual(replayed.forwarded, own.forwarded)) {
    forwarded = {
      ok: true,
      bytes: replayed.forwarded,
      events: [...replayed.events.before, replayed.events.translated, ...replayed.events.after],
      applied: [],
      ...(forward === null ? {} : { fidesPath: forward.path }),
      ...(expansion?.changed
        ? {
            continuationExpanded: {
              previousResponseIdExpanded: expansion.previousResponseIdExpanded,
              itemReferencesExpanded: BigInt(expansion.itemReferencesExpanded),
              includeEncryptedReasoningAdded: expansion.includeEncryptedReasoningAdded,
              expandedBodySha256: expansion.expandedBodySha256,
            },
          }
        : {}),
    };
  } else {
    // Gray's own failure: what the receipt's replay gives is not the body admission inspected. Content-free.
    emitStructuredLog({ level: "error", event: "lane_translation_unreplayable", request_id: run.requestId, from: t.client, to: t.upstream, replayed: replayed.ok, rewritten: own.ok }, { stream: "error" });
    forwarded = { ok: false, error: new ApiError(500, "internal_error") };
  }
  run.laneRelays.laneForwarded.set(key, forwarded);
  return forwarded;
}

/**
 * What the client's bytes decide for `laneTranslatedFor`: the ops Gray declares before the translation, and the
 * translation; null when they are not JSON. The parsed body is let go with the return, before the next turn is waited for.
 */
function translationChosen(run: BodyLimitsRun, t: NonNullable<BodyLimitsRun["facts"]["translation"]>, baseBytes: Uint8Array, o: Dispatch, attested: boolean): ({ readonly before: readonly GrayRewriteOp[] } & ReturnType<typeof translationPolicyForRequest>) | null {
  let client: Json;
  try {
    client = readSerdeBytes(baseBytes).value;
  } catch {
    return null;
  }
  const before: GrayRewriteOp[] = [];
  // A body that lists `models` and names no `model` was translated as a request for the model it is served as
  // (`takeModels` gives it the first listed one, `forModel` a later one). The replay starts from the client's bytes, so
  // Gray declares that model first, as the untranslated lane path does (plan.ts `planOps`); without it the replay's
  // decoder refuses a models-only body or uses a client-tagged model name that can change model-dependent encoding.
  if (t.client !== "gemini" && isObject(client)) {
    if (!Object.hasOwn(client, "model")) before.push({ op: "insert_member", path: "/model", value: o.canonical.model });
    else if (client.model !== o.canonical.model) before.push({ op: "set_member", path: "/model", value: o.canonical.model });
  }
  if (o.parsed.strip && isObject(client) && Object.hasOwn(client, "models")) before.push({ op: "remove_member", path: "/models" });
  if (run.routing.stripProvider && isObject(client) && Object.hasOwn(client, "provider")) before.push({ op: "remove_member", path: "/provider" });
  // On confidential entry with TEE sealed continuation enabled, an explicit Responses `store: true` is normalized via
  // the published `gray-lane-rewrites-v1` `set_member /store false` op before translation so `@gray/protocol`
  // translates cleanly while the entry TEE seals conversation state for follow-up `previous_response_id` turns.
  if (t.client === "open_ai_responses" && run.lane?.continuation !== undefined && isObject(client) && get(client, "store") === true) {
    before.push({ op: "set_member", path: "/store", value: false });
  }
  const chosen = attested
    ? { id: GRAY_LANE_TRANSLATION_V10_ID, policy: GRAY_LANE_TRANSLATION_V10 }
    : translationPolicyForRequest(t.client as TranslatedApi, t.upstream as TranslatedApi, client, o.canonical.model, run.facts.translationCap ?? undefined);
  return { before, ...chosen };
}

/** What is held of a replay while the next turn is waited for: not the translation's own bytes, which are as many again. */
function replayedBy(made: ReturnType<typeof translatedForwarded>) {
  return made.ok ? { ok: true as const, forwarded: made.forwarded, events: made.events } : { ok: false as const };
}

/** What a fides attempt adds to the key of its composed bytes: they carry its route's salt, made of these. */
function fidesCacheKey(fides: FidesTarget | undefined): string {
  return fides === undefined ? "" : `\u0002fides\u0000${fides.routeId}\u0000${fides.scope.upstreamId}\u0000${fides.scope.workspaceId ?? ""}\u0000`;
}

/** Whether two byte strings are the same. */
export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * What an attempt changes in the client's bytes (upstream.ts `BodyEdits`): the request's own spans taken out
 * (`Prepared.removals`) and the attempt's tool-call ids (`forAttempt`), apart and in order. An id inside a span taken
 * out goes with it (a reasoning item carries none: the ids' sites are calls and their outputs).
 */
export function bodyEdits(removals: readonly ScrubSpan[], ids: BodyEdits | undefined): BodyEdits | undefined {
  if (removals.length === 0) return ids;
  const kept = (ids?.edits ?? []).filter((e) => !removals.some((r) => e.start < r.end && r.start < e.end));
  const edits = [...removals.map((r) => ({ start: r.start, end: r.end, text: "" })), ...kept].sort((a, b) => a.start - b.start);
  return { edits, value: ids?.value ?? null };
}
