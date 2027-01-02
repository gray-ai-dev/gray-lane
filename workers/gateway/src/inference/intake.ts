/**
 * A request's intake (`InferenceRun`, inference.ts): the key and the snapshot, the content's scope, the body by tier,
 * the lane's refusals of a body, the routing preference and parameters taken out of it, the key's model scope, a
 * request forwarded to the confidential entry, a model check's ticket, and the loop over the models the customer listed.
 */
import { emitStructuredLog } from "@gray/config/wide-log";
import type { Placement } from "@gray/content";
import { ApiError } from "@gray/errors";
import { BodyScanTrapError, type FusedBodyScan, type Json, type JsonObject, isObject } from "@gray/json";
import { API_FORWARD_HEADER, type TicketUseOutcome } from "@gray/lane-wire";
import { requestLimit } from "@gray/limits";
import { MODEL_CHECK_WORKSPACE_ID } from "@gray/model-check/identity";
import { type CanonicalRequest, TooManyMembers, extractPricingFeatures, outputCandidateCount, unsupportedServiceTier } from "@gray/protocol";
import { DEFAULT_ROUTING_POLICY, type Preference, modeSourceOf, resolveRoutingParams, takeRequestRouting } from "@gray/routing";
import { HandleWatch } from "@gray/tool-ids";
import { modelScopeRefusal } from "../auth.ts";
import { type Body, readBody } from "../body.ts";
import { withinPhase } from "../budget.ts";
import { platformTimers } from "../client.ts";
import { RequestContent } from "../content.ts";
import { authClockTimers } from "../clock.ts";
import { authenticateCustomerEdge } from "../customer-edge-auth.ts";
import { type EntryChatForward, endingWith, entryAnswerUsable, entryServesChain, entryUnreachable, forwardedAnswer, forwardedRequestHeaders } from "../entry-forward.ts";
import { admissionUnavailable } from "../key-rate.ts";
import { verifiableViaApi } from "../lane/api-arrival.ts";
import { confidentialNamesRefusal, confidentialRequestRefusal } from "../confidential.ts";
import { LARGE_BODY_RETRY_AFTER_SECONDS, VM_BODY_LIMIT_SOURCE, intakeBodyBudget, laneRawBodyCap, gatewayMemoryCapacityError, holdJsonParsed, laneJsonParsedBounds, type JsonBodyRefusal, JSON_VALUE_PARSED_BYTES, jsonMembersTooLarge } from "../lane/body-limits.ts";
import { jsonTextValues } from "../lane/json-values.ts";
import { logBodyScanTrapped, noteLargeBodyWaited, warnJsonBodyRejected, warnLargeBodyConcurrencyRejected } from "../lane/bridge-budgets.ts";
import { laneDuplicateKey, laneRoutingInBody, laneRoutingParamsInBody, laneSafeLog, laneToolHandlesUnsupported } from "../lane/hooks.ts";
import { type TicketRefusal, type TicketStoreUnavailable, checkTicket, ticketHeader, ticketUseVerdict } from "../model-check.ts";
import { type ParsedRequest, hasDuplicateKeysBytes, parseHeld, parseStored } from "../parse.ts";
import { laneServes, layeredOver, modelCheckPinned, modelCheckUnpinned, preferenceFacts, registeredOf, routingRefused, takeTags, unadmitted, unreadableDefault, unreadablePreference, verifiableAtLaneError, verifiableUnavailableError, verifiableUpFront } from "../preference.ts";
import { preferenceLevels, statedOf } from "../request-routing.ts";
import { resolveAnthropicBareModel } from "../resolution.ts";
import { turnStart } from "../sinks.ts";
import { type GatewaySnapshot, type KeyRecord, RANKING_WAIT_MS, rankingMarginMs, snapshotTiming } from "../snapshot.ts";
import { spoolPlaintext } from "../spool.ts";
import { handlesInBody, handlesInSpan, siteMember } from "../tool-ids.ts";
import { heavyTurn } from "./heavy-step.ts";
import { onePlace } from "./one-place.ts";
import { closeRate, flushRecord, refuse } from "./record.ts";
import { requestDeadline, spoolOpener, spoolRead } from "./request-body.ts";
import { type ServeModelRun, beginModel, endModel, serveModel } from "./serve-model.ts";
import { pricedAtMsOf } from "./state.ts";
export { pricedAtMsOf };

/** A Gemini request streams by its path's method, whatever its body says (forward_traced). */
function geminiStream(path: string): boolean {
  return path.endsWith(":streamGenerateContent");
}

/**
 * The members of a client body that are Gray's, not its API's (inference.rs `GRAY_MEMBERS`): the routing preference
 * (`provider`) and the routing parameters (`routing`; the parser takes `models` out itself). Each is read where its part
 * of the request is decided, and none is forwarded: a first-party API refuses a member it does not define.
 */
const GRAY_MEMBERS = ["provider", "routing"] as const;

/** Takes Gray's own members (`GRAY_MEMBERS`) out of a parsed body (`without_gray_members`). */
function withoutGrayMembers(value: Json): void {
  if (!isObject(value)) return;
  for (const member of GRAY_MEMBERS) delete (value as JsonObject)[member];
}

/** What intake.ts needs of the run: its state alone. */
export interface IntakeRun extends ServeModelRun {}

/**
 * Whether nothing of a request in `placement` is stored. The workspace is the one the request's key names, so this is
 * known before the body is read.
 */
export const keepsNoContent = (placement: Placement): boolean => placement.kind !== "anonymous" && placement.workspace === MODEL_CHECK_WORKSPACE_ID;

/**
 * The request's content, once its scope is known and before its body is read (content.md 2.7): a
 * usable key's workspace; a revoked or expired key's workspace (stored under `anon/v3/w/`, so its
 * deletion takes these too, content.md 2.2); the anonymous scope without a key or for an unknown one.
 */
export async function openContent(run: IntakeRun, placement: Placement, snapshot: GatewaySnapshot | null): Promise<void> {
  // The confidential lane keeps no request content (design v2 §C.11, M13): its snapshot carries no
  // recipients, its bucket is a stub, and `details()` is never built. Every early return below is
  // still reached in lane mode, so the guard is here rather than at each of them. No recipient is
  // looked up, so none is missed or alerted on; the row says `withheld`, `confidential` (`record`).
  if (run.lane !== null) return;
  if (run.facts.content !== null) return;
  if (keepsNoContent(placement)) {
    run.facts.contentWithheld = true;
    return;
  }
  run.facts.content = await RequestContent.open(
    {
      cfg: run.deps.cfg,
      state: run.deps.content,
      bucket: run.io.content,
      clock: run.deps.clock,
      ...(run.deps.waitTimers === undefined ? {} : { timers: run.deps.waitTimers }),
      background: (p) => run.ctx.waitUntil(p),
      retained: run.retained,
      log: (event) => emitStructuredLog(event, { stream: event.level === "alert" ? "error" : "warn" }),
    },
    snapshot,
    placement,
    run.requestId,
    run.started,
  );
}

/** The isolate's copy of the snapshot as it is, without waiting (a request refused before its key is looked up). */
export function peekSnapshot(run: IntakeRun): GatewaySnapshot | null {
  return run.deps.snapshots.peek(snapshotTiming(run.deps.cfg, { lane: run.lane !== null }), run.deps.clock());
}

export async function serveRequest(run: IntakeRun): Promise<Response> {
  const { cfg, clock } = run.deps;
  const url = new URL(run.request.url);
  const timing = snapshotTiming(cfg, { lane: run.lane !== null });
  // The snapshot's waits (the read, an unknown key's confirmation) are the first of the request's budget before its
  // upstream; their own cap is one whole check (docs/request-path-availability.md 3.3, rule 1).
  const snapshotLeft = () => run.budget.preWait(timing.checkMaxMs ?? timing.waitMs);

  // 1. Canonical customer edge auth: query creds, presented key, snapshot lookup, keyRefusal, and stack-VM check.
  // Stale-snapshot revocation is enforced by `AccountShardDO` in `admit()` and `countKeyRate` (`shard_admitted`),
  // so a Postgres outage does not funnel every workspace's inference traffic through its single `AccountRootDO`.
  const edgeClockTimers = authClockTimers(clock, run.deps.waitTimers);
  const auth = await authenticateCustomerEdge({
    url,
    headers: run.request.headers,
    cfg,
    snapshots: run.deps.snapshots,
    source: run.deps.source,
    background: (p) => run.ctx.waitUntil(p),
    outbound: run.outbound,
    ...(edgeClockTimers === undefined ? {} : { clockTimers: edgeClockTimers }),
    startedAt: run.started,
    waitBudgetMs: snapshotLeft,
    stackRelayId: run.lane?.stackConfig?.relayId ?? null,
    stalePolicy: { kind: "shard_admitted" },
    ...(run.lane === null ? {} : { lane: true }),
    signal: run.request.signal,
  });

  if (auth.kind === "refused") {
    if (auth.scheme !== null) run.caller.authScheme = auth.scheme;
    if (auth.authResult !== null) run.caller.authResult = auth.authResult;
    if (auth.gapMs !== undefined) run.routing.isolateGapMs = auth.gapMs;
    if (auth.tokenHash !== null) run.laneRelays.laneOwner = auth.tokenHash;
    if (auth.snapshot !== null) run.routing.snapshot = auth.snapshot;
    if (auth.refusedKey !== null && auth.authResult !== "lane_entry_required") run.caller.refusedKey = auth.refusedKey;

    if (auth.stage === "query_credentials" || auth.authResult === "missing" || auth.authResult === "malformed") {
      await openContent(run, { kind: "anonymous" }, peekSnapshot(run));
    } else if (auth.authResult === "lane_entry_required" && auth.refusedKey !== null) {
      await openContent(run, { kind: "workspace", workspace: auth.refusedKey.workspaceId }, auth.snapshot);
    } else if (auth.refusedKey !== null) {
      // A revoked, expired, disabled or viewer key still names its workspace: sealed to it (content.md 2.2).
      await openContent(run, { kind: "revoked", workspace: auth.refusedKey.workspaceId }, auth.snapshot);
    } else {
      // No usable snapshot or unknown key: no workspace recipient (content.md 3.7, `no_recipient`).
      await openContent(run, { kind: "anonymous" }, auth.snapshot);
    }
    return refuse(run, auth.error, auth.stage);
  }

  if (run.presence.gone) return refuse(run, new ApiError(499, "client_cancelled"), "auth");
  const { snapshot, key } = auth;
  run.caller.authScheme = auth.scheme;
  run.routing.isolateGapMs = auth.gapMs;
  run.laneRelays.laneOwner = auth.tokenHash;
  run.routing.snapshot = snapshot;
  run.caller.authResult = "ok";
  run.caller.key = key;
  // A usable key: the request counts against its minute, once (`closeRate`).
  run.caller.rateOpen = true;
  await openContent(run, { kind: "workspace", workspace: key.workspaceId }, snapshot);

  try {
    return await closeRate(run, await receive(run, snapshot, key));
  } finally {
    const spooled = run.facts.spooled;
    if (spooled !== null) {
      // The stored body is needed until the last attempt has sent it and the content writer has read
      // its first part; a lifecycle rule on the spool prefix removes what a lost delete leaves.
      const read = run.facts.content?.requestDone ?? Promise.resolve();
      run.ctx.waitUntil(Promise.all([run.answer.relayed, read]).then(() => run.log.emitted).then(() => run.io.content.delete(spooled)).catch(() => {}));
    }
  }
}

/** The log line of a JSON body refused for memory, by the limit that refused it. */
const jsonBodyRejected = (run: Pick<IntakeRun, "requestId">) => (reason: JsonBodyRefusal): void => warnJsonBodyRejected(LARGE_BODY_RETRY_AFTER_SECONDS, run.requestId, reason);

/**
 * 2. The body, by tier, then the rest of the request. It returns the rest's promise without
 * waiting for it, as the steps after it do, so no finished step keeps the body alive while the
 * answer runs: the request path lets go of it once an upstream answered (`releaseRequestBody`).
 */
export async function receive(run: IntakeRun, snapshot: GatewaySnapshot, key: KeyRecord): Promise<Response> {
  const { cfg, clock } = run.deps;
  run.admitting.admission = "body";
  const limit = Number(requestLimit(run.protocol));
  // The confidential lane reads no spooled body (design v2 §A, B3, B5): its cap is the smaller of
  // the API's own limit and the lane's (the tier A/B boundary until measured), and `readBody` answers
  // the existing 413 `request_body_limit` above it once `spool` is undefined. The bytes are kept
  // whole for the lane's own ops and hashes (`laneReceived`); tier A/B already hold them.
  const lane = run.lane;
  const laneCap = lane === null ? null : laneRawBodyCap(run.protocol, lane.timing.bodyMaxBytes);
  const parseMax = laneCap === null ? cfg.bodyParseMaxBytes : Math.min(cfg.bodyParseMaxBytes, laneCap);
  // The same budget on the lane and on the Worker (lane/body-limits.ts `intakeBodyBudget`).
  const budget = intakeBodyBudget(run.answerShare, {
    lane,
    owner: key.workspaceId,
    waitMs: cfg.requestBodyMs,
    ...(run.deps.largeBodyMaxConcurrent === undefined ? {} : { workerLargeBodyMaxConcurrent: run.deps.largeBodyMaxConcurrent }),
    onLargeBodyRejected: (reason) => warnLargeBodyConcurrencyRejected(LARGE_BODY_RETRY_AFTER_SECONDS, run.requestId, reason),
    onJsonBodyRejected: jsonBodyRejected(run),
    layoutMaxBytes: parseMax,
    onBodyScanTrapped: (stage) => logBodyScanTrapped(stage, run.requestId),
    wait: {
      now: run.deps.waitTimers === undefined ? clock : () => run.deps.waitTimers!.now(),
      ...(run.deps.waitTimers === undefined ? {} : { timers: run.deps.waitTimers }),
      signal: run.request.signal,
      onWaited: (end, waitedMs, block) => noteLargeBodyWaited(run.requestId, end, waitedMs, block),
    },
  });
  const jsonReserve = budget.json;
  // When the fused WASM body scanner runs in `weigh`, it computes `mayHoldHandles` in the same pass;
  // otherwise `HandleWatch` watches chunks as they arrive (tool-ids.ts).
  const handles = jsonReserve.finishScan === undefined ? new HandleWatch() : null;
  // The client's upload and its spool are REQUEST_BODY_MS's, not the pre phase's.
  run.facts.bodyDeadline = clock() + cfg.requestBodyMs;
  run.budget.pause();
  const read = await readBody(
    run.request,
    {
      protocol: run.protocol,
      limit: laneCap ?? limit,
      parseMax,
      rawMax: laneCap ?? cfg.bodyRawMaxBytes,
      waitMs: cfg.requestBodyMs,
      ...budget.limits,
      ...(lane === null ? {} : { limitSource: VM_BODY_LIMIT_SOURCE }),
      ...(run.deps.waitTimers === undefined ? {} : { timers: run.deps.waitTimers }),
    },
    lane === null ? run.io.content : undefined,
    (bytes) => run.retained.set("request_body", bytes),
    handles === null ? undefined : (chunk) => handles.push(chunk),
  );
  run.budget.resume();
  if (!read.ok) {
    jsonReserve.release();
    run.retained.set("request_body", 0);
    return refuse(run, read.error, "body");
  }
  const body = read.body;
  let preScan: FusedBodyScan | undefined;
  if (body.tier === "C") {
    jsonReserve.release();
  } else {
    if (!jsonReserve.settle(body.length)) {
      jsonReserve.release();
      run.retained.set("request_body", 0);
      return refuse(run, gatewayMemoryCapacityError(), "body");
    }
    if (jsonReserve.finishScan !== undefined) {
      try {
        preScan = jsonReserve.finishScan(body.bytes);
      } catch (error) {
        jsonReserve.release();
        run.retained.set("request_body", 0);
        if (error instanceof BodyScanTrapError) return refuse(run, new ApiError(500, "internal_error"), "body");
        throw error;
      }
    }
  }
  const bodyRead = clock();
  run.facts.requestComplete = true;
  run.facts.bodyReadMs = bodyRead - run.started;
  run.facts.bodyTier = body.tier;
  run.facts.requestBytes = body.length;
  run.retained.set("request_body", body.tier === "C" ? 0 : body.length);
  if (run.lane !== null) run.laneRelays.laneReceived = body.tier === "C" ? null : body.bytes;
  bodyContent(run, body);
  run.facts.mayHoldHandles = preScan !== undefined ? preScan.mayHoldHandles : (handles?.found ?? false);
  if (!(await heavyTurn(run, "parse"))) return refuse(run, new ApiError(499, "client_cancelled"), "body");
  return afterBody(run, snapshot, key, body, bodyRead, preScan);
}

/**
 * The body read: a tier C body's spool is noted for its deletion, and the content writer takes the request
 * part. A spooled body's first part it reads itself, in the background, decrypted from its start and
 * cancelled at the cap (content.md 3.4, 3.8); a held body it seals from the held bytes as views while the
 * request path holds them (content.md 3.1 step 2).
 */
export function bodyContent(run: IntakeRun, body: Body): void {
  if (body.tier === "C") {
    run.facts.spooled = body.key;
    const spool = { key: body.key, length: body.length, identity: body.identity };
    run.facts.content?.requestSpooled(() => run.outbound.run(() => spoolPlaintext(run.deps.env.CONTENT, spool), false), body.length);
  } else {
    run.facts.content?.requestHeld(body.bytes);
  }
}

/**
 * The confidential lane's fixed refusals of a body (design v2 §A), in the design's order:
 *
 * - a Gray tool-call id handle (`gtc1_`): the lane resolves none, so the vendor would see an opaque
 *   id; starting a conversation on the lane is the documented migration rule (M25);
 * - a member name twice anywhere `applyDeclaredChanges` reads the body: the lane refuses rather than
 *   re-serialise, a deliberate difference from the main lane (M3).
 *
 * The checks run over the bytes as received, before the parse re-serialised anything. `parsed` is
 * the parse `afterBody` just made; its `layout` already holds one member per key (the last of a
 * repeated top-level key), so the duplicate check reads the body again with `@gray/json`'s serde
 * reader, which is the reader whose "last wins" rule the main lane's re-serialisation follows.
 *
 * A Responses continuation (`previous_response_id`, `conversation`) is not refused here (the owner's decision of
 * 2026-11-21): it is routed to the endpoint that issued the response it names, once the routes are known (`lanePin`).
 */
export function laneBodyRefusal(run: IntakeRun, bytes: Uint8Array, parsed: ParsedRequest): ApiError | null {
  if (run.lane === null) return null;
  // A Gemini request is served too, on the entry's endpoint routes (docs/design/lane-provider-routes.md sections 2, 7),
  // under the same refusals: Gray forwards its bytes as they came (`laneForwardedFor`).
  // A duplicate anywhere is the lane's fixed 400. Tier A records `duplicateKeys` from `parseClientBody`;
  // Tier B detects duplicates in streaming mode (`DuplicateKeyScan`) without materializing a conversation AST.
  let duplicateKeys: boolean;
  try {
    duplicateKeys = parsed.duplicateKeys ?? (parsed.whole && parsed.body !== null ? parsed.body.duplicateKeys : hasDuplicateKeysBytes(bytes, run.deps.cfg.bodyParseMaxBytes));
  } catch (error) {
    if (error instanceof TooManyMembers) {
      return jsonMembersTooLarge(error.limit);
    }
    throw error;
  }
  if (duplicateKeys) return laneDuplicateKey();
  // `mayHoldHandles` is only a prefilter: it also fires on the escaped `<`/`>` that Go's and
  // Gson's JSON writers emit by default, and on any literal `gtc1_` in ordinary text. The lane
  // refuses only a body that really holds a handle **at a tool-call id site** (F2 hooks-3), which
  // is the search `RequestToolIds.resolve` makes with the same two helpers.
  if (run.facts.mayHoldHandles && laneBodyHoldsHandles(run, bytes, parsed, parsed.value)) return laneToolHandlesUnsupported();
  return null;
}

/**
 * Whether a body the prefilter flagged really holds a handle at a tool-call id site (F2 hooks-3):
 * the same sites and the same `parseHandle` test `RequestToolIds.resolve` uses, from the same two
 * helpers in `tool-ids.ts`. A tier B body is searched in its conversation member's span, as the
 * resolve does; a body whose member the layout cannot place holds none the lane could forward.
 */
export function laneBodyHoldsHandles(run: IntakeRun, bytes: Uint8Array, parsed: ParsedRequest, value: Json): boolean {
  if (parsed.whole) return handlesInBody(run.protocol, value).length > 0;
  const member = siteMember(run.protocol);
  const span = member === null ? undefined : parsed.layout?.members.find((found) => found.key === member);
  if (member === null || span === undefined) return false;
  return handlesInSpan(run.protocol, member, bytes, span.valueStart, span.valueEnd).sites.length > 0;
}

export async function afterBody(run: IntakeRun, snapshot: GatewaySnapshot, key: KeyRecord, body: Body, bodyRead: number, preScan?: FusedBodyScan): Promise<Response> {
  const { cfg } = run.deps;
  const protocol = run.protocol;
  run.admitting.admission = "parse";
  // The customer's routing is read and removed from the body before the body is parsed or forwarded
  // (@gray/routing `takeRequestRouting`): first-party APIs reject unknown body fields, so a member left in place would
  // become a provider-side 400. The preference is the body's `provider` member or the preference members of the
  // `x-gray-routing` header; the routing parameters (r17) are the body's `routing` member or the header's routing
  // members, and are left out of every upstream body as `provider` is. At the lane the body's `provider` goes out of the
  // forwarded bytes as a declared rewrite (`remove_member /provider`, gray-lane-rewrites-v1; docs/design/one-address.md),
  // which the receipt names; a Gemini body has no declared op, so there the preference is the header's alone. The lane
  // has no declared op for `routing`: a body's member there is its 400 on every protocol, and the header carries the
  // parameters (docs/utility-routing.md "Request parameters").
  let preferenceRefused = false;
  const take = (value: Json): ApiError | null => {
    if (run.lane !== null) {
      const full = holdJsonParsed(run.answerShare, run.answerShare.jsonParsedBytes + jsonTextValues(value) * JSON_VALUE_PARSED_BYTES, key.workspaceId, laneJsonParsedBounds(run.lane?.timing.jsonParsedHeldMaxBytes), jsonBodyRejected(run));
      if (full !== null) return full;
    }
    const stated = isObject(value) && Object.hasOwn(value, "provider");
    const routing = isObject(value) && Object.hasOwn(value, "routing");
    if (run.lane !== null && ((stated && protocol === "gemini") || routing)) {
      preferenceRefused = true;
      return stated && protocol === "gemini" ? laneRoutingInBody() : laneRoutingParamsInBody();
    }
    // Out of the parsed value, which the translation decodes strictly, and marked for the overlay of a body read in
    // part (tier B, C), whose members the upstream body is spliced from.
    const routed = takeRequestRouting(value, run.request.headers);
    if (!routed.ok) {
      preferenceRefused = true;
      return routingRefused(routed.code, routed.message);
    }
    // The request's own parameters alone: an API key's stored default names no mode (r21), whatever r20 stored in it.
    run.routing.routingParams = resolveRoutingParams(routed.request, snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY);
    run.routing.routingStated = statedOf(routed.request);
    run.routing.routingModeSource = modeSourceOf(routed.request);
    run.routing.preference = routed.preference;
    run.routing.stripProvider = stated;
    run.routing.stripRouting = routed.source === "body";
    return null;
  };
  // A tier C body's scan holds at most one value of BODY_RAW_MAX_BYTES, what a tier B body holds whole.
  const parsed =
    body.tier === "C"
      ? await spoolRead(run, () => parseStored(protocol, spoolOpener(run, body), cfg.bodyParseMaxBytes, run.facts.pathModel, cfg.bodyRawMaxBytes, take))
      : parseHeld(protocol, body.tier, body.bytes, run.facts.pathModel, cfg.bodyParseMaxBytes, take, {
          detectDuplicates: run.lane !== null,
          ...(preScan === undefined ? {} : { preScan }),
        });
  if (parsed instanceof ApiError) return refuse(run, parsed, preferenceRefused ? "preference" : "parse");
  if (body.tier !== "C") {
    run.facts.requestBody = body.bytes;
    const laneRefusal = laneBodyRefusal(run, body.bytes, parsed);
    if (laneRefusal !== null) return refuse(run, laneRefusal, "parse");
  }
  // A Gemini request streams by its method, whatever its body says (forward_traced).
  let canonical: CanonicalRequest = protocol === "gemini" ? { ...parsed.canonical, stream: geminiStream(run.path) } : parsed.canonical;
  // Each model string gives up its tag (`model@pattern`, preference.ts `takeTags`), and on Anthropic Messages a bare
  // model id without a vendor prefix resolves to `anthropic/<id>` when that exact id exists in the catalogue
  // (`resolveAnthropicBareModel`): from here on the body, the path's model and the chain name the resolved models
  // alone; `tagged.tags` is left untouched (still empty when no model carried `@`), the raw bytes stay untouched for
  // receipts and `forwardToEntry`, and the request record keeps `models` as the client sent it.
  const tagged = takeTags(snapshot, canonical.model, parsed.models);
  if (!tagged.ok) return refuse(run, unreadablePreference(tagged.code, tagged.message), "preference");
  const anyNitro = (tagged.nitro?.length ?? 0) > 0;
  const namesRefused = confidentialNamesRefusal(tagged.confidential, tagged.nitro);
  if (namesRefused !== null) return refuse(run, namesRefused, "preference");
  if (tagged.confidential !== undefined) run.routing.preference = run.routing.preference.asConfidential();
  const resolvedModel = protocol === "anthropic_messages" ? resolveAnthropicBareModel(snapshot, protocol, tagged.model) : tagged.model;
  const resolvedModels = protocol === "anthropic_messages" ? tagged.models.map((m) => resolveAnthropicBareModel(snapshot, protocol, m)) : tagged.models;
  if (tagged.tags.length > 0 || anyNitro || resolvedModel !== canonical.model) {
    canonical = { ...canonical, model: resolvedModel };
    if (run.facts.pathModel !== null) run.facts.pathModel = resolvedModel;
    else if (isObject(parsed.value)) (parsed.value as JsonObject).model = resolvedModel;
  }
  const chain = resolvedModels.length === 0 ? [canonical.model] : resolvedModels;
  run.facts.model = canonical.model;
  run.facts.stream = canonical.stream;
  run.facts.toolCount = canonical.tools.length;
  run.facts.turnStart = parsed.whole ? turnStart(canonical) : null;
  run.admitting.listedModels = parsed.models;
  run.admitting.laneServed = run.lane === null && laneServes(snapshot, chain, protocol, run.deps.clock());

  // The key's model scope. A key restricted to some models must allow every model the request lists, not
  // only the one it is served by: which one serves is decided later, by supply the customer does not control.
  for (const model of chain) {
    const scope = modelScopeRefusal(key, model);
    if (scope !== null) return refuse(run, scope, "model_scope");
  }
  let candidates: number;
  try {
    candidates = outputCandidateCount(protocol, parsed.value);
  } catch {
    return refuse(run, new ApiError(400, "invalid_protocol_request"), "parse");
  }
  // OpenAI's flex processing is a tier no route offers or prices: refused before anything is routed, held or sent.
  if (unsupportedServiceTier(protocol, parsed.value) !== null) {
    return refuse(
      run,
      new ApiError(400, "unsupported_service_tier")
        .withParam("service_tier")
        .withMessage('Gray does not support the `flex` service tier (`service_tier: "flex"`). Send the request again without `service_tier`, or with `"auto"`, `"default"` or `"priority"`.'),
      "parse",
    );
  }
  // The request's preference layered over the defaults its key and its workspace set (`layered_preference`):
  // a request narrows them and never widens them; a stored default this gateway cannot read refuses the
  // request (503), since an organization's constraint is never silently dropped.
  run.admitting.admission = "preference";
  const own = run.routing.preference;
  const requestedServiceTier = extractPricingFeatures(protocol, parsed.value).serviceTier;
  const nitroAt = (index: number): boolean => tagged.nitro?.[index] === true;
  const layer = (index: number) =>
    layeredOver(
      snapshot,
      key.routing ?? null,
      key.workspaceId,
      own.withTierOptIn(nitroAt(index) ? "nitro" : requestedServiceTier === "priority" ? "priority" : "none"),
      chain[index]!,
      tagged.tags[index] ?? null,
    );
  const layered = layer(0);
  if (!layered.ok) return refuse(run, unreadableDefault(layered.code), "preference");
  run.routing.preference = layered.preference;
  run.routing.preferenceRecord = preferenceFacts(layered.preference, layered.sources);
  run.routing.preferenceSettingSources = layered.settingSources;
  // The routing record's preference by level, of each model the request lists: its routes, its tag.
  const levelsOf = (index: number) => preferenceLevels(snapshot, key.routing ?? null, key.workspaceId, own, chain[index]!, protocol, tagged.tags[index] ?? null);
  if (layered.preference.confidential) {
    const refused = confidentialRequestRefusal({
      atEntry: run.lane !== null,
      viaApi: run.lane?.arrival === "gray_api",
      protocol,
      trustSources: layered.settingSources.trustedHosts,
      body: parsed.whole ? parsed.value : null,
      bytes: body.length,
      limitBytes: run.deps.cfg.bodyParseMaxBytes,
    });
    if (refused !== null) return refuse(run, refused, "preference");
  }
  // docs/design/one-address.md: a request that reached the VM through Gray's API had its TLS ended at Cloudflare, so
  // nothing here verifies it end to end; a verifiable preference is refused before anything is admitted or sent.
  if (run.lane?.arrival === "gray_api" && layered.preference.verifiable) return refuse(run, verifiableViaApi(new URL(run.request.url).origin, layered.settingSources.trustedHosts), "preference");
  // Patterns are resolved against one model's routes: a request that states any is layered again for each
  // later model it lists.
  const preferences = [layered.preference];
  const settingSourcesList = [layered.settingSources];
  if (tagged.tags.length > 0 || anyNitro || layered.preference.resolvedForModel()) {
    for (let index = 1; index < chain.length; index++) {
      const later = layer(index);
      if (!later.ok) return refuse(run, unreadableDefault(later.code), "preference");
      preferences.push(later.preference);
      settingSourcesList.push(later.settingSources);
    }
  }
  // No route of this gateway is verifiable but in lane mode: a `verifiable` request is answered here, before any
  // route is looked at, translated or admitted (`verifiableUpFront`), and tries no next model.
  const upFront = verifiableUpFront(run.lane !== null, snapshot, registeredOf(snapshot), layered.preference, chain, protocol, true, run.deps.clock());
  if (upFront !== null) {
    const upFrontError =
      upFront === "verifiable_routes_unavailable"
        ? verifiableUnavailableError({ model: chain[0] ?? null, sources: layered.settingSources.trustedHosts, standardAvailable: false })
        : atEntry(run, unadmitted(upFront).error);
    return refuse(run, upFrontError, "preference");
  }
  // An older client's chat at this address, with no verifiable preference (refused just above, never forwarded), for a
  // model the confidential entry serves on this API (`entryServes`): the entry serves it, so it reaches every route
  // (docs/design/one-address.md). Not a model check, which the console sends for this gateway's own route, not a body
  // that states `provider` (the entry takes it out as a declared rewrite, but a relay stack's VM does so only from the
  // stack release that has the rule, so until every stack VM runs one such a request stays here), not a body that states
  // `routing` (the entry takes none out and refuses it, 400 naming the header: docs/utility-routing.md "Request
  // parameters"; the header goes on with the request), and not a model the entry has no route of here (the entry never
  // forwards a request back): those are answered here as before.
  const entry = run.deps.entryChat;
  if (run.lane === null && entry !== undefined && !run.routing.stripProvider && !run.routing.stripRouting && ticketHeader(run.request.headers) === null && entryServesChain(snapshot, chain, protocol)) return forwardToEntry(run, entry, body);
  // At the entry nothing is forwarded (docs/design/standard-media-at-entry.md section 2.9): a request for models the
  // entry has no route of, and translates onto none, gets the entry's own answer below (resolution.ts `unrouted`).
  if (run.presence.gone) return refuse(run, new ApiError(499, "client_cancelled"), "body");
  // A ModelTrace probe is a model check only with the ticket the console signed for it (`takeModelCheck`). It checks one
  // route: its own preference names that endpoint alone, with fallbacks refused, for one model; the stored defaults
  // layered over it only narrow it. Anything else is refused before anything is held or sent.
  const checked = await takeModelCheck(run, snapshot, key, own, parsed.models, body);
  if (checked !== null) return checked;
  if (run.presence.gone) return refuse(run, new ApiError(499, "client_cancelled"), "ranking");

  // The ranking base every model's ranking reads, refreshed first when the isolate has none it can use.
  await refreshedRanking(run);
  if (run.presence.gone) return refuse(run, new ApiError(499, "client_cancelled"), "ranking");

  // Capture the request's single pricing instant once at admission start, before the model chain loop
  // and relaxed-floor pass, and carry it unchanged through every attempt, fallback, retry, and settlement.
  run.facts.pricedAtMs = run.deps.clock();

  // Each model is tried only after the one before it had no eligible provider or failed every attempt it
  // was allowed, in the customer's order and never another (forward_traced). The last model's refusal is
  // the answer, and none is tried once the request's time has run out: a later model has what is left of it.
  const deadline = requestDeadline(run, bodyRead);
  let refused: Response | null = null;
  const first: { readonly parsed: ParsedRequest; readonly canonical: CanonicalRequest } = { parsed, canonical };
  let turn = first;
  // On multi-model lists (`models: [A, B]`), try every listed model inside its own Band 0 before stepping any model
  // across the 1.5x price band: the caller's explicit model fallback order takes precedence over capacity fallback.
  run.routing.deferCrossBandFallback = chain.length > 1;
  for (let index = 0; index < chain.length; index++) {
    if (run.presence.gone) {
      run.log.deferRecord = false;
      return refuse(run, new ApiError(499, "client_cancelled"), "routes");
    }
    if (index > 0 && run.deps.clock() >= deadline) break;
    const last = index === chain.length - 1;
    const model = chain[index]!;
    // The last model's refusal waits too while a model is queued for cross-band fallback or the relaxed-floor pass below,
    // so that the request writes one record and releases what it holds once, whichever pass ends it (`flushRecord`).
    beginModel(run, index, model, last && run.routing.relaxable.length === 0 && run.routing.capacityFallbackModels.length === 0);
    run.routing.lastOfPass = last;
    run.routing.nitro = nitroAt(index);
    run.routing.preference = preferences[index] ?? run.routing.preference;
    run.routing.preferenceSettingSources = settingSourcesList[index] ?? run.routing.preferenceSettingSources;
    run.routing.preferenceLevels = levelsOf(index);
    if (index > 0) {
      const again = await forModel(run, body, model);
      if (again instanceof ApiError) {
        run.log.deferRecord = false;
        return refuse(run, again, "parse");
      }
      turn = again;
    }
    const served = await serveModel(run, snapshot, key, turn.parsed, body, turn.canonical, candidates, bodyRead);
    // A model pinned to the endpoint that holds a Responses continuation failed there: the continuation
    // stays with that endpoint, and the request ends. A model with no route there was never pinned.
    if (served.kind === "response" || run.admitting.pinned) {
      flushRecord(run);
      return served.response;
    }
    refused = served.response;
    if (last) break;
    endModel(run);
  }
  // Multi-model Pass 2: every listed model failed inside its Band 0 (or had no Band 0 route). Now retry the models
  // whose Band 0 was strictly `"busy"` with stepped cross-band fallback enabled, in the caller's original model order.
  const capacityFallbackModels = [...run.routing.capacityFallbackModels];
  run.routing.deferCrossBandFallback = false;
  if (capacityFallbackModels.length > 0 && !run.presence.gone && run.deps.clock() < deadline) {
    run.routing.lastOfPass = false;
    for (let i = 0; i < capacityFallbackModels.length; i++) {
      if (run.presence.gone) {
        run.log.deferRecord = false;
        return refuse(run, new ApiError(499, "client_cancelled"), "routes");
      }
      if (i > 0 && run.deps.clock() >= deadline) break;
      const index = capacityFallbackModels[i]!;
      const last = i === capacityFallbackModels.length - 1 && run.routing.relaxable.length === 0;
      const model = chain[index]!;
      endModel(run);
      beginModel(run, index, model, last, true);
      run.routing.nitro = nitroAt(index);
      run.routing.preference = preferences[index] ?? run.routing.preference;
      run.routing.preferenceSettingSources = settingSourcesList[index] ?? run.routing.preferenceSettingSources;
      run.routing.preferenceLevels = levelsOf(index);
      if (index === 0) {
        turn = first;
      } else {
        const again = await forModel(run, body, model);
        if (again instanceof ApiError) {
          run.log.deferRecord = false;
          return refuse(run, again, "parse");
        }
        turn = again;
      }
      const served = await serveModel(run, snapshot, key, turn.parsed, body, turn.canonical, candidates, bodyRead);
      if (served.kind === "response" || run.admitting.pinned) {
        flushRecord(run);
        return served.response;
      }
      refused = served.response;
    }
  }
  // Every model the request lists was refused (or its time ran out before the next one). The models whose ranking the
  // preset's own `min_availability` alone refused are tried again, in the list's order, with that floor relaxed
  // (docs/utility-routing.md "Constraints and the price cap"): a model or a translation target that passed as it is has
  // already been served by now, so a relaxed floor serves only a request that would otherwise be refused.
  const relaxable = [...run.routing.relaxable];
  if (relaxable.length > 0 && !run.presence.gone && run.deps.clock() < deadline) {
    run.routing.relaxFloor = true;
    run.routing.lastOfPass = false;
    for (let i = 0; i < relaxable.length; i++) {
      if (run.presence.gone) {
        run.log.deferRecord = false;
        return refuse(run, new ApiError(499, "client_cancelled"), "routes");
      }
      if (i > 0 && run.deps.clock() >= deadline) break;
      const index = relaxable[i]!;
      const last = i === relaxable.length - 1;
      const model = chain[index]!;
      endModel(run);
      beginModel(run, index, model, last, true);
      run.routing.nitro = nitroAt(index);
      run.routing.preference = preferences[index] ?? run.routing.preference;
      run.routing.preferenceLevels = levelsOf(index);
      if (index === 0) {
        turn = first;
      } else {
        const again = await forModel(run, body, model);
        if (again instanceof ApiError) {
          run.log.deferRecord = false;
          return refuse(run, again, "parse");
        }
        turn = again;
      }
      const served = await serveModel(run, snapshot, key, turn.parsed, body, turn.canonical, candidates, bodyRead);
      if (served.kind === "response" || run.admitting.pinned) {
        flushRecord(run);
        return served.response;
      }
      refused = served.response;
    }
  }
  // The last refusal is the answer.
  flushRecord(run);
  return refused!;
}

/**
 * Before the request ranks (Option B of the ranking freshness change; production lane-bridge, Z16: requests served without
 * their floor read a base 98.8 s to 114.9 s old): when the isolate's ranking base cannot serve (none, one past
 * CONFIG_ALERT_AGE_MS, or one without the roots' records), the request waits for one (snapshot.ts `refreshRanking`)
 * before every read of it, the formula's routes, the constraints and its session's route (`utilityRoutesOf`) among them.
 * At most RANKING_WAIT_MS, and never into the share of the pre budget the account admission needs: one whole admit
 * attempt (ACCOUNT_ADMIT_ATTEMPT_MS, at most ACCOUNT_ADMIT_BUDGET_MS) stays for it, so a slow bridge never turns into a
 * 503 `billing_admission_unavailable`; with less left the request does not wait at all. It does not wait either while a
 * wait cannot bring a base (the source's syncs with the collector fail, its answers carry no roots' records, or a
 * request's wait ended without a base in the last RANKING_AHEAD_MS: `SnapshotCache.waitsForRanking`), so in an outage a
 * request asks nothing more and pays nothing for it. A base that does not come leaves the request ranked as before,
 * without the checks that read the feed (ranking.ts says so). The main gateway and the entry share this path and the
 * isolate's cache.
 */
async function refreshedRanking(run: IntakeRun): Promise<void> {
  const { cfg, clock } = run.deps;
  const now = clock();
  // The request's one freshness verdict is the base at `now` (state.ts `rankingFeedAt`): every read of the feed after it,
  // each model's ranking, a refit's and the record's, judges the base at this time, never at a later clock of its own.
  run.routing.rankingFeedAt = now;
  // A base that crosses CONFIG_ALERT_AGE_MS within what the pre budget has left is refreshed now, while the request can
  // still wait for it (Z17, lane-1: a base current at intake was stale 200 ms later, at the ranking, `waited_ms` null).
  const marginMs = rankingMarginMs(cfg.configAlertAgeMs, run.budget.preLeft());
  if (run.deps.snapshots.fed(now + marginMs)) return;
  const reserveMs = Math.min(cfg.accountAdmitAttemptMs, cfg.accountAdmitBudgetMs);
  const waitMs = Math.min(RANKING_WAIT_MS, run.budget.preLeft() - reserveMs);
  const baseTiming = snapshotTiming(cfg, { lane: run.lane !== null, signal: run.request.signal });
  const timing = run.deps.waitTimers === undefined ? baseTiming : { ...baseTiming, timers: run.deps.waitTimers };
  const refreshed = await run.deps.snapshots.refreshRanking(run.deps.source, timing, now, (p) => run.ctx.waitUntil(p), waitMs, (call) => run.outbound.run(call), marginMs);
  run.routing.rankingWaitMs = refreshed.waited ? Math.max(0, clock() - now) : 0;
}

/**
 * `verifiable_routes_at_lane` names the confidential entry's address when this gateway forwards chat there
 * (LANE_ENTRY_ORIGIN); every other refusal, and that one without the setting, is the catalog's.
 */
export function atEntry(run: IntakeRun, error: ApiError): ApiError {
  const entry = run.deps.entryChat;
  if (entry === undefined || error.code !== "verifiable_routes_at_lane") return error;
  return verifiableAtLaneError(entry.origin, run.routing.preferenceSettingSources.trustedHosts);
}

/**
 * The request goes to the confidential entry as the client sent it (docs/design/one-address.md): the same method, path
 * and query (a client's base URL included), the body bytes read here (a spooled body read back as it streams), the
 * client's headers but the hop-by-hop, address, proxy and Gray's own, and this gateway's `x-gray-api-forward` mark.
 * The entry admits, bills, records and answers it; its answer streams back as it came. This gateway keeps no record
 * of it (the entry's is the request's one record: two would list one request twice) and counts nothing against the
 * key: it lets go of what the request holds here, its content unwritten. An entry that does not answer is the
 * client's 502 `upstream_unavailable`, recorded here as a failure: nothing was billed.
 *
 * Until the entry has the body, a spooled one is kept: its delete waits on `relayed` (`authorized`), which settles
 * once the entry read the stream to its end or its answer ended, whichever is first (an entry that refuses before it
 * reads needs no more of it). Until the answer has reached the client, or the client left, the request counts as in
 * flight here (`load`), as an answer this gateway serves itself does.
 */
export async function forwardToEntry(run: IntakeRun, entry: EntryChatForward, body: Body): Promise<Response> {
  const url = new URL(run.request.url);
  const target = new URL(`${url.pathname}${url.search}`, entry.origin);
  const headers = forwardedRequestHeaders(run.request.headers);
  let bodyDone!: () => void;
  run.answer.relayed = new Promise<void>((resolve) => (bodyDone = resolve));
  let payload: BodyInit | null;
  if (body.tier === "C") {
    const opened = await spoolOpener(run, body)();
    payload = opened === null ? null : endingWith(opened, bodyDone);
    if (opened === null) bodyDone();
    headers.set("content-length", String(body.length));
  } else {
    payload = body.bytes;
    bodyDone();
  }
  let answer: Response;
  try {
    headers.set(API_FORWARD_HEADER, await entry.mark({ method: run.request.method, host: target.host, pathAndQuery: `${target.pathname}${target.search}` }, run.deps.clock()));
    // Not followed (`redirect: "manual"`), and ended with the client's request (docs/cloudflare-native.md 5.6).
    answer = await entry.fetch(
      new Request(target, { method: run.request.method, headers, body: payload, redirect: "manual", signal: run.request.signal, ...(payload instanceof ReadableStream ? { duplex: "half" } : {}) } as RequestInit),
    );
  } catch (error) {
    bodyDone();
    emitStructuredLog({ level: "error", event: "lane_entry_unreachable", request_id: run.requestId, error: error instanceof Error ? error.message : String(error) }, { stream: "error" });
    return refuse(run, entryUnreachable(), "preference");
  }
  if (!entryAnswerUsable(answer)) {
    bodyDone();
    await answer.body?.cancel().catch(() => undefined);
    emitStructuredLog({ level: "error", event: "lane_entry_unreachable", request_id: run.requestId, status: answer.status }, { stream: "error" });
    return refuse(run, entryUnreachable(), "preference");
  }
  // Its place in the count is given back once, by whoever took the request's end (`forwarded`, or `record` before it).
  const counted = forwarded(run);
  if (answer.status < 200 || answer.status >= 300) {
    emitStructuredLog({ level: "warn", event: "chat_forwarded_to_entry", request_id: run.requestId, status: answer.status }, { stream: "warn" });
  }
  return forwardedAnswer(answer, () => {
    bodyDone();
    if (counted) run.deps.load.leave();
  });
}

/**
 * A request the entry answered (`forwardToEntry`): what it holds here is let go, and nothing is recorded or counted
 * against its key. Its place in the isolate's count (`load`) is given back when the forwarded answer ends.
 */
export function forwarded(run: IntakeRun): boolean {
  if (run.log.recorded) return false;
  run.log.recorded = true;
  run.log.pendingRecord = null;
  run.answer.pendingErrorBody = null;
  run.log.deferRecord = false;
  run.caller.rateOpen = false;
  for (const release of run.facts.holds) release();
  run.answerShare.release();
  run.facts.content?.discard();
  run.facts.requestBody = null;
  run.retained.set("request_body", 0);
  return true;
}

/**
 * Whether the request is a model check (`modelCheck`; model-check.ts; docs/model-authenticity-workflow.md, "Probes are
 * not billed", decided with the user on 2026-11-04), once its body is read and its preference taken: a request without
 * a ticket header is served as before, and nothing is asked. A ticket that fails a check before its one-time id
 * (`checkTicket`) makes an ordinary request, said at warn level with its reason only (`model_check_ticket_refused`).
 * One that passes them must pin one route (else 400 `model_check_unpinned`, its id unused). On the main gateway it is
 * then a model check: the main gateway keeps no record of the ids used (decided with the user on 2026-11-05;
 * model-check.ts says why). On the lane entry its id is used in the bridge's record within what the pre phase leaves:
 * not fresh, an ordinary request (`reused`, or the record's own refusal); the record not answering (a throw, no answer
 * in that time, no record at all) or full, 503 `billing_admission_unavailable` with `retry-after: 1`, never free (the
 * console sends the probe again with a new ticket). Null: go on, a model check or not; else the request's answer. A
 * fingerprint probe's shards are from here on asked for one place at a time (one-place.ts).
 */
export async function takeModelCheck(run: IntakeRun, snapshot: GatewaySnapshot, key: KeyRecord, own: Preference, models: readonly string[], body: Body): Promise<Response | null> {
  const ticket = ticketHeader(run.request.headers);
  if (ticket === null) return null;
  const checked = await checkTicket({
    ticket,
    keys: snapshot.modelCheckKeys,
    workspace: key.workspaceId,
    own,
    body,
    now: run.deps.clock(),
    // On the main gateway a model check comes over the console's service binding, never from the internet: Cloudflare
    // sets cf-connecting-ip on every request from the internet and a client cannot take it off (decided with the user
    // on 2026-11-03). The lane entry is reached over the internet by design.
    serviceBinding: run.lane === null ? !run.request.headers.has("cf-connecting-ip") : null,
  });
  if (!checked.ok) {
    ticketRefused(run, checked.reason);
    return null;
  }
  if (!modelCheckPinned(own, models, snapshot)) return refuse(run, modelCheckUnpinned(), "preference");
  // The main gateway asks no record (decided with the user on 2026-11-05): a ticket reaches it only over the console's
  // service binding, the one binding of its default entrypoint, and the console signs a new ticket for every request.
  if (run.lane === null) {
    run.caller.modelCheck = true;
    run.caller.modelCheckPin = own.only[0]!;
    run.caller.fingerprintCheck = checked.fingerprint;
    if (checked.fingerprint) Object.assign(run.io, onePlace(run.io.endpoints));
    return null;
  }
  const store = run.io.modelCheckTickets;
  if (store === null) return ticketStoreUnavailable(run, "no_store");
  let outcome: TicketUseOutcome;
  try {
    outcome = await withinPhase(store.use(checked.id, checked.expiresAtMs), run.budget.preWait(run.deps.cfg.accountAdmitAttemptMs), run.deps.waitTimers ?? run.deps.timers ?? platformTimers);
  } catch {
    return ticketStoreUnavailable(run, "unanswered");
  }
  // Only a fresh id makes a model check; a full record is one that cannot remember (review r8 minor 6).
  const verdict = ticketUseVerdict(outcome);
  if (verdict.kind === "unavailable") return ticketStoreUnavailable(run, verdict.reason);
  if (verdict.kind === "refused") {
    ticketRefused(run, verdict.reason);
    return null;
  }
  run.caller.modelCheck = true;
  run.caller.modelCheckPin = own.only[0]!;
  run.caller.fingerprintCheck = checked.fingerprint;
  if (checked.fingerprint) Object.assign(run.io, onePlace(run.io.endpoints));
  return null;
}

/**
 * The lane entry's record of used tickets made no answer the request can use (none configured, none in time, full):
 * 503 `billing_admission_unavailable`, never free, said at warn level with why.
 */
export function ticketStoreUnavailable(run: IntakeRun, reason: TicketStoreUnavailable): Response {
  emitStructuredLog(laneSafeLog({ level: "warn", event: "model_check_ticket_store_unavailable", request_id: run.requestId, reason }), { stream: "warn" });
  return refuse(run, admissionUnavailable(), "preference");
}

/** A ticket that made no model check, said with its reason and the request's id only: never the ticket or any of its claims. */
export function ticketRefused(run: IntakeRun, reason: TicketRefusal): void {
  const line = { level: "warn", event: "model_check_ticket_refused", request_id: run.requestId, reason };
  emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "warn" });
}

/**
 * The request as its client would have sent it for `model`, a later model it listed (`Call::for_model`):
 * its body parsed again, without `models`, and naming `model`, so that every check reads the model it is
 * served as (the tool gate refuses a request whose body names another model than the one it is served as,
 * `trust_request_model_mismatch`). The upstream body gets the route's own model either way. A tier C body
 * is scanned again from R2, as its first parse was.
 */
export async function forModel(run: IntakeRun, body: Body, model: string): Promise<{ readonly parsed: ParsedRequest; readonly canonical: CanonicalRequest } | ApiError> {
  const { cfg } = run.deps;
  const protocol = run.protocol;
  // The first parse read Gray's own members; this one only leaves them out (`without_gray_members`), as the first
  // left them out of the body every later model is parsed from.
  const take = (value: Json): null => {
    withoutGrayMembers(value);
    return null;
  };
  const parsed = body.tier === "C" ? await spoolRead(run, () => parseStored(protocol, spoolOpener(run, body), cfg.bodyParseMaxBytes, run.facts.pathModel, cfg.bodyRawMaxBytes, take)) : parseHeld(protocol, body.tier, body.bytes, run.facts.pathModel, undefined, take);
  if (parsed instanceof ApiError) return parsed;
  if (isObject(parsed.value)) (parsed.value as JsonObject).model = model;
  const canonical: CanonicalRequest = protocol === "gemini" ? { ...parsed.canonical, stream: geminiStream(run.path) } : parsed.canonical;
  return { parsed, canonical: { ...canonical, model } };
}
