/**
 * A model API request from its arrival to its admission (`ModelApiRun`, apis.ts): the snapshot and the key, the body at
 * the entry, the routing preference, and the routes.
 */
import { emitStructuredLog } from "@gray/config/wide-log";
import { ApiError } from "@gray/errors";
import { UNDECODED } from "@gray/holds";
import { type Json, isObject } from "@gray/json";
import { type ApiRequest, type MediaRoute, type UnmeasuredInputClip, decodeApi, matchVideoUnitPrice, serviceableApi, takesForm } from "@gray/media";
import { DEFAULT_ROUTING_POLICY, modeSourceOf, resolveRoutingParams, takeRequestRouting } from "@gray/routing";
import { modelScopeRefusal } from "../auth.ts";
import { authClockTimers } from "../clock.ts";
import { confidentialApiRefusal, confidentialNamesRefusal } from "../confidential.ts";
import { authenticateCustomerEdge } from "../customer-edge-auth.ts";
import { verifiableViaApi } from "../lane/api-arrival.ts";
import { LARGE_BODY_RETRY_AFTER_SECONDS } from "../lane/body-limits.ts";
import { warnJsonBodyRejected } from "../lane/bridge-budgets.ts";
import { laneRoutingParamsInBody, laneSafeLog } from "../lane/hooks.ts";
import { routeClassOfRoutes } from "../lane/observability.ts";
import { entryBodyHash, entryBodyRefusal, entryStandardApi, keyReturnsResult, readEntryBody, statedModel } from "../lane/standard-api.ts";
import type { LaneDeps } from "../lane/types.ts";
import { mediaRouteOf, mediaSettings } from "../media.ts";
import { imageEditInputMediaTermsOf, inputMediaTermsOf, pricedQuoteOf, unmeasuredPricedClip } from "../money.ts";
import { ignoreNarrowedToSingleSupplier } from "../inference/settle-pure.ts";
import { layeredOver, stripConfidential, stripNitro, tierAdmitted, untagged, preferenceFacts, refsOf, registeredOf, retainAdmitted, routingFilterExcludedError, routingMaxPriceExcludedError, routingRefused, type Unadmitted, unreadableDefault, unreadablePreference, unverifiable, verifiableUnavailableError, verifiableUpFront, trustedRoute } from "../preference.ts";
import { listFilter, preferenceLevels, statedOf } from "../request-routing.ts";
import { regionUnavailableError, unrouted } from "../resolution.ts";
import { PRICE_OVERFLOW_SKIP, filterByPriceOverflow, healthyPriceAnchors, priceOverflowUnavailableError, rankKeyOf, regionMatches, releaseOutdated, withinMaxPrice, comparedRates } from "../routes.ts";
import { type GatewaySnapshot, isVideoOfferRoutable, type KeyRecord, type RouteRecord, takesTraffic, snapshotTiming } from "../snapshot.ts";
import type { MediaCandidate, ApiRunCore } from "./state.ts";
import { encoder, hexDigest, contract, streams } from "./pure.ts";
import { videoIo } from "./io.ts";
import { cleanupInflight, abandon } from "./hold.ts";
import { refuse, closeRate } from "./record.ts";
import { preferenceRefusedFactsOf } from "./route-steps.ts";
import { entryRoute } from "./send.ts";
import { replayEntryVideo } from "./video.ts";
import { admit } from "./admit.ts";

const CONTAINER_NAMES: Readonly<Record<string, string>> = { mp4: "MP4", mov: "MOV", webm: "WebM", mp3: "MP3", wav: "WAV", m4a: "M4A", ogg: "Ogg", flac: "FLAC" };

/**
 * Reads `:confidential` (and `:nitro` in either order, as `takeTags` reads them) from a model API's stated model name.
 * A model name ending in `:confidential` always asks for confidential serving; combining `:confidential` with `:nitro`
 * is refused up front (`confidentialNamesRefusal`). Non-confidential model names stay untouched.
 */
function readConfidentialSuffix(
  snapshot: Pick<GatewaySnapshot, "routes" | "mapped">,
  stated: string,
): { readonly ok: true; readonly model: string; readonly confidential: boolean } | { readonly ok: false; readonly error: ApiError } {
  const outer = stripConfidential(snapshot, stated);
  const nitro = stripNitro(snapshot, outer.model);
  const inner = stripConfidential(snapshot, nitro.model);
  const confidential = outer.confidential || inner.confidential;
  if (confidential && nitro.nitro) {
    const refused = confidentialNamesRefusal([true], [true]);
    if (refused !== null) return { ok: false, error: refused };
  }
  return { ok: true, model: confidential ? inner.model : stated, confidential };
}

/**
 * The refusal of a reference clip whose duration Gray cannot read, on a request every route of which prices that
 * clip's input seconds: 400 `unsupported_input_reference` (public `unsupported_parameter`) on the clip's field. This is
 * the one place the customer-facing sentence lives.
 */
export function unmeasuredClipError(clip: UnmeasuredInputClip): ApiError {
  const container = CONTAINER_NAMES[clip.container] ?? clip.container;
  return new ApiError(400, "unsupported_input_reference")
    .withParam(clip.param)
    .withMessage(
      `The reference ${clip.kind} in \`${clip.param}\` is not supported: Gray cannot read the duration of this ${container} file, and this model charges by input ${clip.kind} seconds. Re-encode the file with a readable duration, or choose a model that does not charge for input ${clip.kind}.`,
    );
}

export async function served(run: ApiRunCore): Promise<Response> {
  try {
    return await closeRate(run, await serveRequest(run));
  } catch (error) {
    const wasCharged = run.billing === "charged";
    if (wasCharged) {
      run.billing = "unsettled";
      run.charged = null;
      run.chargedSides = null;
      run.chargeSeq = null;
      abandon(run, error, "request_failed");
      return await closeRate(run, refuse(run, new ApiError(503, "billing_finalize_failed"), run.admission));
    }
    if (error instanceof ApiError) {
      cleanupInflight(run, error.code);
      return await closeRate(run, refuse(run, error, run.admission));
    }
    abandon(run, error, "request_failed");
    return await closeRate(run, refuse(run, new ApiError(500, "internal_error"), run.admission));
  }
}

export async function serveRequest(run: ApiRunCore): Promise<Response> {
  const { cfg, clock } = run.deps;
  const url = new URL(run.request.url);
  const timing = snapshotTiming(cfg, { lane: true });
  // The snapshot's waits (the read, an unknown key's confirmation) are the first of the request's budget before its
  // upstream; their own cap is one whole check (docs/request-path-availability.md 3.3, rule 1), as inference.ts.
  const snapshotLeft = () => run.budget.preWait(timing.checkMaxMs ?? timing.waitMs);

  // 1. Canonical customer edge auth: query creds, presented key, snapshot lookup, and keyRefusal.
  // Non-replay media requests rely on `AccountShardDO` (`admit()` / `countKeyRate`) under `shard_admitted` so a
  // Postgres outage does not funnel traffic through a single `AccountRootDO`; `replayEntryVideo` runs bounded
  // `verifyStaleKey` before touching `VideoStore` when `Idempotency-Key` is present on a stale snapshot.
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
    stalePolicy: { kind: "shard_admitted" },
    lane: true,
    signal: run.request.signal,
  });

  if (auth.kind === "refused") {
    if (auth.scheme !== null) run.authScheme = auth.scheme;
    if (auth.authResult !== null) run.authResult = auth.authResult;
    if (auth.gapMs !== undefined) run.isolateGapMs = auth.gapMs;
    if (auth.tokenHash !== null) run.laneOwner = auth.tokenHash;
    if (auth.snapshot !== null) run.snapshot = auth.snapshot;
    return refuse(run, auth.error, auth.stage);
  }

  if (run.presence.gone) return refuse(run, new ApiError(499, "client_cancelled"), "auth");
  const { snapshot, key } = auth;
  run.authScheme = auth.scheme;
  run.isolateGapMs = auth.gapMs;
  run.laneOwner = auth.tokenHash;
  run.snapshot = snapshot;
  run.authResult = "ok";
  run.key = key;
  // A usable key: the request counts against its minute, once (`closeRate`).
  run.rateOpen = true;

  // The request key (`request_id`): from the client's Idempotency-Key, else this request's own id.
  const idempotency = run.request.headers.get("idempotency-key");
  if (idempotency !== null) {
    if (!/^[\t\x20-\x7e]{1,256}$/.test(idempotency)) return refuse(run, new ApiError(400, "invalid_idempotency_key"), "idempotency");
    run.requestKey = await hexDigest(encoder.encode(`${key.workspaceId}:${key.keyId}:${idempotency}`));
    run.clientKey = true;
  } else {
    run.requestKey = run.requestId;
  }

  // The entry serves the standard APIs on a provider's own API (`serveEntry`), and nothing else here. A video create
  // needs the entry's job store (an entry without one, a relay stack VM, serves none).
  if (!entryStandardApi(run.protocol) || (run.protocol === "open_ai_videos" && videoIo(run) === null)) return refuse(run, new ApiError(404, "unsupported_protocol"), "auth");
  // 0. A repeated video create answers with the job its key made, before its body is read (section 2.7).
  if (keyReturnsResult(run.protocol) && run.clientKey) {
    if (run.presence.gone) return refuse(run, new ApiError(499, "client_cancelled"), "auth");
    const replayed = await replayEntryVideo(run, snapshot, key, auth.stale);
    if (replayed !== null) return replayed;
  }
  if (run.presence.gone) return refuse(run, new ApiError(499, "client_cancelled"), "auth");
  return serveEntry(run, snapshot, key, run.lane);
}

/**
 * Reads the request's routing (@gray/routing `takeRequestRouting`, as inference.ts reads it): a JSON `body`'s `provider`
 * and `routing`, taken out of it (null: a multipart form, which has no place for them), and the `x-gray-routing` header;
 * its routing parameters resolved over the snapshot's policy; a refusal is 400 (`routingRefused`). Null once read.
 */
export function takeRouting(run: ApiRunCore, snapshot: GatewaySnapshot, body: Json | null): Response | null {
  const routed = takeRequestRouting(body, run.request.headers);
  if (!routed.ok) return refuse(run, routingRefused(routed.code, routed.message), "preference");
  // The request's own parameters alone: an API key's stored default names no mode (r21), whatever r20 stored in it.
  run.routingParams = resolveRoutingParams(routed.request, snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY);
  run.routingStated = statedOf(routed.request);
  run.routingModeSource = modeSourceOf(routed.request);
  run.preference = routed.preference;
  return null;
}

/**
 * The request's preference layered over the defaults its key and its workspace set, as the generation APIs
 * layer it (`layered_preference`): a request narrows them and never widens them; a stored default this
 * gateway cannot read refuses the request (503). Null once layered.
 */
export function layer(run: ApiRunCore, snapshot: GatewaySnapshot, key: KeyRecord): Response | null {
  run.admission = "preference";
  let own = run.preference;
  if (run.model !== null) {
    const suffix = readConfidentialSuffix(snapshot, run.model);
    if (!suffix.ok) return refuse(run, suffix.error, "preference");
    if (suffix.confidential) {
      run.model = suffix.model;
      own = own.asConfidential();
    }
  }
  const layered = layeredOver(snapshot, key.routing ?? null, key.workspaceId, own, run.model, run.modelTag);
  if (!layered.ok) return refuse(run, unreadableDefault(layered.code), "preference");
  run.preference = layered.preference;
  run.preferenceRecord = preferenceFacts(layered.preference, layered.sources);
  run.preferenceSettingSources = layered.settingSources;
  if (run.model !== null) run.preferenceLevels = preferenceLevels(snapshot, key.routing ?? null, key.workspaceId, own, run.model, run.protocol, run.modelTag);
  // Confidential serving is only available on Chat Completions, Responses and Messages (`confidentialApiRefusal`),
  // whichever way it was set (suffix, body, header, API key default or workspace default). Model APIs pick their routes
  // here and never reach `serveModel`, so the refusal stands before body decoding, routing, credit hold, or any send.
  if (layered.preference.confidential) return refuse(run, confidentialApiRefusal(), "preference");
  const models = run.model === null ? [] : [run.model];
  // A request that reached the confidential VM through Gray's API had its TLS ended at Cloudflare: nothing here
  // verifies it end to end (inference.ts, docs/design/one-address.md).
  if (run.lane.arrival === "gray_api" && layered.preference.verifiable) return refuse(run, verifiableViaApi(new URL(run.request.url).origin, layered.settingSources.trustedHosts), "preference");
  // At the entry a `verifiable` request is answered once its routes are read (`route`): no lane relay serves a model
  // API, so none is left.
  const upFront = verifiableUpFront(true, snapshot, registeredOf(snapshot), layered.preference, models, run.protocol, false, run.deps.clock());
  if (upFront !== null) {
    const upFrontError =
      upFront === "verifiable_routes_unavailable"
        ? verifiableUnavailableError({ model: run.model, sources: layered.settingSources.trustedHosts, standardAvailable: false })
        : new ApiError(400, upFront satisfies Unadmitted);
    return refuse(run, upFrontError, "preference");
  }
  return null;
}

/**
 * The request path of a standard API at the confidential entry (docs/design/standard-media-at-entry.md sections 2.2
 * to 2.4), from its body to its routes:
 *
 *  2. the body, held in memory within the lane's bounds (lane/standard-api.ts `readEntryBody`): JSON within the
 *     lane's body cap, a form within LANE_FORM_MAX_BYTES and counted against the isolate's memory budget;
 *  3. the routing preference, as chat's at the entry: `x-gray-routing` and a JSON body's `provider`, layered over
 *     the key's and the workspace's defaults;
 *  4. the model. One the entry has no route of on this API is answered by `route` as any model without a route is (resolution.ts `unrouted`); nothing is forwarded
 *     (docs/design/standard-media-at-entry.md section 2.9);
 *  5. what the entry refuses of a body it serves (`entryBodyRefusal`), and its API's own decoding in the entry's
 *     reading (@gray/media `decodeApi`): the formats and shapes Gray would have to convert are refused, nothing is
 *     sent.
 *
 * Then the routes, the hold, the attempts and the answer (`route`).
 */
export async function serveEntry(run: ApiRunCore, snapshot: GatewaySnapshot, key: KeyRecord, lane: LaneDeps): Promise<Response> {
  const { cfg, clock } = run.deps;
  run.admission = "body";
  const form = takesForm(run.protocol, run.request.headers.get("content-type"));
  const jsonBytes = Math.min(cfg.bodyParseMaxBytes, lane.timing.bodyMaxBytes);
  // The client's upload is REQUEST_BODY_MS's, not the pre phase's.
  run.budget.pause();
  const body = await readEntryBody(
    run.request,
    run.protocol,
    form,
    {
      jsonBytes,
      formBytes: cfg.laneFormMaxBytes,
      waitMs: cfg.requestBodyMs,
      pooledBytes: cfg.laneFormHeldMaxBytes,
      owner: key.workspaceId,
      ...(lane.timing.jsonBodyHeldMaxBytes === undefined ? {} : { jsonPooledBytes: lane.timing.jsonBodyHeldMaxBytes }),
      ...(lane.timing.jsonParsedHeldMaxBytes === undefined ? {} : { jsonParsedPooledBytes: lane.timing.jsonParsedHeldMaxBytes }),
      onJsonBodyRejected: (reason) => warnJsonBodyRejected(LARGE_BODY_RETRY_AFTER_SECONDS, run.requestId, reason),
      ...(run.deps.waitTimers === undefined ? {} : { timers: run.deps.waitTimers }),
    },
    run.answerShare,
    (bytes) => run.retained.set("request_body", bytes),
  );
  run.budget.resume();
  if (body instanceof ApiError) return refuse(run, body, "body");
  if (run.presence.gone) return refuse(run, new ApiError(499, "client_cancelled"), "body");
  run.requestComplete = true;
  run.requestBytes = body.bytes.length;
  run.bodyTier = "A";
  run.bodyReadMs = clock() - run.started;

  run.admission = "preference";
  // The routing parameters (r17) are the `x-gray-routing` header's alone here: the entry declares no op that takes a
  // body's `routing` member out (`entryOps`), so a JSON body stating one, or a form with a part of that name, is 400
  // naming the header, as on the entry's generation APIs (inference.ts; docs/utility-routing.md "Request parameters").
  // The preference is a JSON body's `provider` or the header's; a multipart form's only place for it is the header.
  const routingInBody = body.kind === "json" ? isObject(body.value) && Object.hasOwn(body.value, "routing") : body.parts.some((part) => part.name === "routing");
  if (routingInBody) return refuse(run, laneRoutingParamsInBody(), "preference");
  const routed = takeRouting(run, snapshot, body.kind === "json" ? body.value : null);
  if (routed !== null) return routed;

  run.admission = "parse";
  const stated = statedModel(body);
  if (stated instanceof ApiError) return refuse(run, stated, "parse");
  const named = untagged(snapshot, stated);
  if (!named.ok) return refuse(run, unreadablePreference(named.code, named.message), "preference");
  const suffix = readConfidentialSuffix(snapshot, named.model);
  if (!suffix.ok) return refuse(run, suffix.error, "preference");
  run.modelTag = named.tag;
  run.model = suffix.model;
  if (suffix.confidential) run.preference = run.preference.asConfidential();
  const scope = modelScopeRefusal(key, suffix.model);
  if (scope !== null) return refuse(run, scope, "model_scope");
  const layered = layer(run, snapshot, key);
  if (layered !== null) return layered;

  run.admission = "parse";
  const refused = entryBodyRefusal(body, run.protocol);
  if (refused !== null) return refuse(run, refused, "parse");
  let api: ApiRequest;
  try {
    api = decodeApi(run.protocol, body.kind === "json" ? { kind: "json", value: body.value } : { kind: "form", parts: body.parts }, mediaSettings(cfg), true);
  } catch (error) {
    if (error instanceof ApiError) return refuse(run, error, "parse");
    throw error;
  }
  if (named.tag !== null) api = { ...api, model: named.model };
  run.entryBody = body;
  run.laneReceivedHash = await entryBodyHash(body);
  return route(run, snapshot, key, api);
}

/** 5. The routes that can serve the request, each the entry's and priced for the request's selectors. */
export async function route(run: ApiRunCore, snapshot: GatewaySnapshot, key: KeyRecord, api: ApiRequest): Promise<Response> {
  const { cfg, clock } = run.deps;
  run.admission = "routes";
  const now = clock();
  const live = snapshot.routes.filter(
    (r) =>
      takesTraffic(r, now) &&
      !releaseOutdated(r, now) &&
      r.model === api.model &&
      r.protocol === run.protocol &&
      tierAdmitted(run.preference, r) &&
      isVideoOfferRoutable(r, cfg),
  );
  const records = live.filter((r) => !api.stream || streams(r));
  // A streamed request that only routes without streaming could take is told which capability it needs (400
  // `unsupported_capability` naming streaming, apis/mod.rs `capability_unproved`), not to retry for a provider.
  if (records.length === 0) {
    const withinCeiling = (r: RouteRecord) => {
      const priced = pricedQuoteOf(r.quote, cfg.platformFeeBps, api.selectors, now, api.strictSelectors === true, api.videoPricing);
      return priced !== undefined && withinMaxPrice(run.preference.maxPrice, priced.rate, UNDECODED);
    };
    const pausedServes = (r: RouteRecord, reached: boolean) =>
      reached &&
      tierAdmitted(run.preference, r) &&
      retainAdmitted(run.preference, registeredOf(snapshot), [r], refsOf, trustedRoute({ atLane: run.lane !== null, nowMs: now }, run.preference.trustedHosts), unverifiable(true, false)).ok &&
      regionMatches(snapshot.workspaces[key.workspaceId]?.region ?? "any", r.serviceRegion) &&
      entryRoute(run, r) &&
      withinCeiling(r);
    const error = unrouted(snapshot, { ...contract(api.model, run.protocol), stream: api.stream }, run.protocol, now, false, undefined, run.preference, cfg.laneVideoV25Wire, { scope: key.models, feeBps: cfg.platformFeeBps }, undefined, pausedServes);
    if (error.code === "all_endpoints_in_recovery" && error.retryAfter !== undefined) run.recoveryRetryAfterS = Number(error.retryAfter);
    return refuse(run, error, "routes");
  }
  run.routeClass = routeClassOfRoutes(records);
  // The customer's own filter, applied as the generation path applies it (`retain_admitted`): a reference
  // naming nothing registered, or a filter that leaves no route, refuses the request (400). A request kept to trusted
  // hosts keeps the routes `trustedRoute` admits: no lane relay serves a model API, and an eligible AWS Bedrock route
  // only where its endpoint maps one (the console maps Bedrock to Responses alone); with none, it is told none serves it.
  const trusted = trustedRoute({ atLane: run.lane !== null, nowMs: now }, run.preference.trustedHosts);
  const admitted = retainAdmitted(run.preference, registeredOf(snapshot), records, refsOf, trusted, unverifiable(true, false));
  if (!admitted.ok) {
    // The request's own lists left this model no route: its routing record says what they left out, of the routes the
    // request could use (a trusted request's trusted routes alone, as serve-model.ts records them), never others.
    if (admitted.code === "routing_filter_excluded_all") {
      const listed = run.preference.verifiable ? records.filter(trusted) : records;
      const filtered = listed.map((record) => ({ key: rankKeyOf(record, api.stream, run.rankRegion), record, by: listFilter(run.preference, ...refsOf(record)) }));
      run.routingFacts = preferenceRefusedFactsOf(run, snapshot, api.model, filtered);
      return refuse(run, routingFilterExcludedError(api.model, run.preferenceSettingSources.filters), "routes");
    }
    if (admitted.code === "verifiable_routes_unavailable") {
      return refuse(
        run,
        verifiableUnavailableError({ model: api.model, sources: run.preferenceSettingSources.trustedHosts, standardAvailable: records.length > 0 }),
        "routes",
      );
    }
    return refuse(run, new ApiError(400, admitted.code), "routes");
  }
  if (admitted.routes.length > 0) run.routeClass = routeClassOfRoutes(admitted.routes);
  const region = snapshot.workspaces[key.workspaceId]?.region ?? "any";
  const preIgnoreEligible = (run.preference.verifiable ? records.filter(trusted) : records).filter(
    (r) => regionMatches(region, r.serviceRegion) && entryRoute(run, r) && isVideoOfferRoutable(r, cfg),
  );
  run.ignoreSingleSupplier = ignoreNarrowedToSingleSupplier(run.preference, preIgnoreEligible, refsOf);
  const inRegion = admitted.routes.filter((r) => regionMatches(region, r.serviceRegion));
  if (inRegion.length === 0) return refuse(run, regionUnavailableError(api.model, region), "region");
  run.routeClass = routeClassOfRoutes(inRegion);
  // The entry opens no Gray-sealed credential: an attempt takes its provider's key from the entry's own table
  // (`entryKey`), and a lane without that table (a relay stack VM) serves none of these routes.
  const strictSelectors = api.strictSelectors === true;
  const candidates: MediaCandidate[] = [];
  const unpriced: RouteRecord[] = [];
  let hasUnitPricedEntryRoute = false;
  let videoPricingRefusal: { readonly param: string; readonly summary: string } | undefined;
  let unmeasuredRefusal: UnmeasuredInputClip | undefined;
  for (const record of inRegion) {
    if (!entryRoute(run, record) || !isVideoOfferRoutable(record, cfg)) continue;
    const hasUnitPrices = Object.keys(record.quote.media.unitPrices).length > 0;
    if (hasUnitPrices) hasUnitPricedEntryRoute = true;
    const isV25Offer = api.videoPricing !== undefined && record.quote.media.pricingVersion === "2.5";
    if (isV25Offer && hasUnitPrices) {
      const matched = matchVideoUnitPrice(record.quote.media.unitPrices, api.videoPricing);
      if (!matched.ok) {
        if (matched.reason !== "no_price" && videoPricingRefusal === undefined) {
          videoPricingRefusal = { param: matched.param, summary: matched.summary };
        }
        unpriced.push(record);
        continue;
      }
    }
    if (api.videoPricing !== undefined) {
      const terms = inputMediaTermsOf(record.quote, cfg.platformFeeBps, api.videoPricing);
      if (terms != null && "unpriced" in terms) {
        videoPricingRefusal ??= { param: "resolution", summary: `reference video at ${terms.unpriced}` };
        unpriced.push(record);
        continue;
      }
    }
    const priced = pricedQuoteOf(record.quote, cfg.platformFeeBps, api.selectors, now, strictSelectors, api.videoPricing);
    if (priced === undefined || ((strictSelectors || isV25Offer) && priced.rate.media.unit === undefined)) {
      unpriced.push(record);
      continue;
    }
    if (run.protocol === "open_ai_image_edits" && api.inputImages !== undefined) {
      const terms = imageEditInputMediaTermsOf(record.quote, cfg.platformFeeBps, api.inputImages);
      if (terms === undefined) {
        unpriced.push(record);
        continue;
      }
    }
    // A route whose offer prices the input seconds of a clip Gray could not measure cannot take the request: it would
    // hold and settle 0 of those seconds while its provider is paid for them (owner ruling 2026-12-15). The check is per
    // route, not per request: a route that does not price that kind still serves the clip, as before.
    const unmeasured = api.videoPricing === undefined ? null : unmeasuredPricedClip(record.quote, api.videoPricing.inputMedia.unmeasured);
    if (unmeasured !== null) {
      unmeasuredRefusal ??= unmeasured;
      continue;
    }
    candidates.push({ record, media: mediaRouteOf(record, priced.rate.media.unit !== undefined), priced });
  }
  if (candidates.length === 0) {
    // Every route that could otherwise serve prices a clip it cannot measure: the client's to fix, so a 400 naming the
    // clip, not a 503. It takes precedence over a pricing-option refusal, since it names what to change.
    if (unmeasuredRefusal !== undefined) {
      const line = { level: "warn", event: "video_input_unmeasured", request_id: run.requestId, media_kind: unmeasuredRefusal.kind, container: unmeasuredRefusal.container, clip: unmeasuredRefusal.param };
      // Content-free (laneSafeLog checks each value), so a container Gray should learn to measure shows up in the logs.
      emitStructuredLog(laneSafeLog(line), { stream: "warn" });
      return refuse(run, unmeasuredClipError(unmeasuredRefusal), "routes");
    }
    if (hasUnitPricedEntryRoute && (strictSelectors || videoPricingRefusal !== undefined)) {
      const detail = api.strictSelectorDetail ?? videoPricingRefusal;
      const err = new ApiError(400, "unsupported_parameter").withMessage(
        `No verified provider of this model currently prices the requested video option(s)${detail === undefined ? "" : ` (${detail.summary})`}. Send the request without those options or choose another model.`,
      );
      return refuse(run, detail === undefined ? err : err.withParam(detail.param), "routes");
    }
    // No route here prices the request (its quote changed or has no price for it), or none of the routes in the region is
    // one this Worker serves (Brief 10 S1: a price change and an unservable model are told apart, neither is capacity).
    return refuse(run, new ApiError(503, unpriced.length > 0 ? "supplier_quote_unavailable" : "no_available_provider"), "routes");
  }
  let kept: MediaRoute[];
  try {
    kept = serviceableApi(run.protocol, api, candidates.map((c) => c.media));
  } catch (error) {
    if (error instanceof ApiError) return refuse(run, error, "routes");
    throw error;
  }
  const serviceable = candidates.filter((c) => kept.includes(c.media));
  if (serviceable.length === 0) return refuse(run, new ApiError(503, "supplier_quote_unavailable"), "routes");
  // The customer's `max_price` (`price_routes` through `bound_routes`): these APIs' bodies are not classified by
  // what they can be billed at, so a ceiling bounds every input-side rate their quotes set (`UNDECODED`); a route
  // billed by units is within any per-token ceiling. None left within it: 400 routing_max_price_excluded_all.
  run.admission = "pricing";
  const maxPrice = run.preference.maxPrice;
  const affordable = serviceable.filter((c) => withinMaxPrice(maxPrice, c.priced.rate, UNDECODED));
  if (affordable.length === 0) {
    // The ceiling priced out every route the request had: its routing record says so, with the rates it compared.
    const filtered = serviceable.map((c) => {
      const { input, output } = comparedRates(c.priced.rate, UNDECODED);
      return { key: rankKeyOf(c.record, api.stream, run.rankRegion), record: c.record, by: { by: "max_price" as const, input: Number(input), output: Number(output) } };
    });
    run.routingFacts = preferenceRefusedFactsOf(run, snapshot, api.model, filtered);
    return refuse(run, routingMaxPriceExcludedError(api.model, run.preferenceSettingSources.maxPrice), "pricing");
  }
  if (run.presence.gone) return refuse(run, new ApiError(499, "client_cancelled"), "pricing");
  let keptAffordable = affordable;
  if (run.preference.priceOverflowGuardActive(run.routingParams.maxPriceMultiple !== null)) {
    // As for text (`modelPriceFloorAnchors`): an auto-paused route anchors no floor, and a failing one kept serving
    // anchors it only while no healthy route is left.
    const items = affordable.map((candidate) => ({ candidate, record: candidate.record, rate: candidate.priced.rate }));
    const overflow = filterByPriceOverflow(items, healthyPriceAnchors(items), run.routingParams.workload);
    if (overflow.excluded.length > 0) {
      run.priceOverflowExcluded = overflow.excluded.length;
      for (const ex of overflow.excluded) run.skippedRoutes.push({ endpointId: ex.candidate.record.endpointId, reason: PRICE_OVERFLOW_SKIP });
      if (overflow.kept.length === 0) return refuse(run, priceOverflowUnavailableError(), "pricing");
      keptAffordable = overflow.kept.map((item) => item.candidate);
    }
  }
  return admit(run, snapshot, key, api, keptAffordable);
}
