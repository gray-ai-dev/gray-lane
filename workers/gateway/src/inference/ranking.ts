/**
 * A model's routes ranked for admission (`InferenceRun`, inference.ts): the session, the steering and the plan's order,
 * its probe, what the request ranked by, the routing record's facts, and the head's permit asked for beside admission.
 */
import { emitStructuredLog } from "@gray/config/wide-log";
import type { ApiError } from "@gray/errors";
import type { CanonicalRequest } from "@gray/protocol";
import { DEFAULT_ROUTING_POLICY, drawsExploration, isCongestionModeActive, isNitroRouteTier, type RestView, type SessionRecord, type SessionRouteState, routePreferenceOf, sessionRedraw, sessionSeed, workloadCost } from "@gray/routing";
import { routeTierOf } from "@gray/snapshot";
import { admitDispatch, type AdmittedRoute } from "../route-admission.ts";
import { workspaceHome } from "../account.ts";
import { billedInputOf } from "../billed.ts";
import { type ParsedRequest, hasTranslatedState, operatorLockOf } from "../parse.ts";
import { orderPlan, planReasons, sessionState, steering } from "../plan-order.ts";
import { isSessionDeclined, isSessionUnguarded, isolateSessions, planPreference, tierAdmitted, utilityRefusal, warmCarryPaused } from "../preference.ts";
import { isolateHangs, putLast } from "../client-hangs.ts";
import { fullPeer } from "../lane/full-peers.ts";
import { laneSafeLog } from "../lane/hooks.ts";
import { isolateDeclines, isolateSoftCapacity, resolveCongestionMode } from "../declines.ts";
import { type RoutingFacts, asksFeedChecks, formulaRefusal, poolRefusedFacts, preferenceRefusedFacts, routingFactsOf, sessionFactsOf, sharesOf } from "../request-routing.ts";
import { REST_EGRESS_REGION, recoveryRefusal, shardRestView } from "../rests.ts";
import { type Route, type UtilityAsk, type UtilityRoutes, feedAvailable, feedUnavailableReason, nitroHasUpgradeLead, noteEstimates, orderedOf, passesConstraints, presetBandAsk, presetFloorAlone, rankKeyOf, rankUtility, rankedFeed, rankedWith, rankingBaseAge, relaxedAsk, floorHidesRefusal, prefersReasoning, provesReasoning, reasoningFirst, routePrice, unflooredAsk, routeProbeLeases, unselectedOf, utilityRoutesOf, withPriceOverflowGuidance } from "../routes.ts";
import { candidatesOf, constraintSkips, utilityCandidates } from "../sinks.ts";
import { type GatewaySnapshot, type KeyRecord, routeServes } from "../snapshot.ts";
import { agentThinking, opencodeAgent } from "../traffic-evidence.ts";
import { type DispatchEnvRun, acquire, modelBlockGates } from "./dispatch-env.ts";
import { poolFallbackCapRefused } from "./pool-unavailable.ts";
import { noteRelaxable, refuse, unserved } from "./record.ts";
import { presetFloor, rankingFeedAt, requestExploreSeed } from "./state.ts";
import { requestDeadline } from "./request-body.ts";
import { entryPeers, rankRegion } from "./stack-routes.ts";
import { issuerRoutes } from "./tool-call-ids.ts";
import type { HeadPermit, ModelResult } from "./types.ts";
import { isolateUnfunded, withoutNewProbes } from "../unfunded.ts";

/** What ranking.ts needs of the run beyond its state: the steps of other sections it calls. */
export interface RankingRun extends DispatchEnvRun {}

/** What a model's routes are ranked from: the request, its key, and the routes its constraints and price cap exclude. */
export interface RankInput {
  readonly snapshot: GatewaySnapshot;
  readonly key: KeyRecord;
  readonly parsed: ParsedRequest;
  readonly canonical: CanonicalRequest;
  readonly billed: () => ReturnType<typeof billedInputOf>;
  readonly bodyRead: number;
  readonly requestKey: string;
  /** The routes the request's constraints and price cap exclude: none of its candidates, ranked with them. */
  readonly excluded: readonly Route[];
}

/** One refit's plan: the routes ranked, the plan, the routes the ranking kept, the head's permit, the workspace's home. */
export interface RankedPlan {
  readonly routes: Route[];
  readonly plan: AdmittedRoute<Route>[];
  readonly kept: readonly AdmittedRoute<Route>[];
  /** The routes the preset's availability floor alone left out (routes.ts `presetFloorAlone`): a relay's decline may go on to them. */
  readonly afterDecline: readonly AdmittedRoute<Route>[];
  readonly head: Promise<HeadPermit> | null;
  readonly home: ReturnType<typeof workspaceHome>;
}

/**
 * The endpoints a request tries after its others. A customer's own order still goes first (`orderPlan`):
 *
 * - those its session's streams hung at lately (client-hangs.ts);
 * - those whose stack VMs all lately had no room for a body as large (lane/full-peers.ts);
 * - beside translated routes, the native ones when the conversation returns what an earlier translated turn left (a `gr1.`
 *   carrier): a provider's own API takes no signature it did not issue, and the lane declares no change that removes one.
 */
function goesLast(run: RankingRun, a: RankInput, routes: readonly Route[], nowMs: number): ReadonlySet<string> {
  const last = new Set<string>();
  if (run.routing.session !== null) for (const id of (run.deps.hangs ?? isolateHangs()).avoided(a.key.workspaceId, run.routing.session.key, nowMs)) last.add(id);
  const peers = entryPeers(run);
  if (peers !== null) {
    for (const { record } of routes) {
      const usable = record.lane == null ? [] : peers.registry.usable(record.lane.relayId);
      if (usable.length > 0 && usable.every((peer) => fullPeer(peer, run.facts.requestBytes, nowMs))) last.add(record.endpointId);
    }
  }
  if (run.facts.mixedPool === null || !routes.some((r) => r.record.protocol !== run.protocol)) return last;
  const expansion = run.zdr.laneTranslatedExpansion;
  if (!hasTranslatedState(run.protocol, a.parsed.value) && !(expansion?.changed === true && hasTranslatedState(run.protocol, expansion.expandedValue))) return last;
  for (const r of routes) if (r.record.protocol === run.protocol) last.add(r.record.endpointId);
  return last;
}

/** Returned by `rankPlan` during a cross-band capacity fallback pass when no route in the fallback band can be ranked or dispatched, stopping the walk so `admit` restores Band 0's truthful 503 without prematurely recording a refusal. */
export interface FallbackBandUnadmitted {
  readonly kind: "fallback_unadmitted";
}

/**
 * One refit's plan: the routes ranked (those the constraints excluded with them), the session, the plan's order and its
 * probe, the routing record's evidence and facts, and the head's permit asked for beside admission.
 */
export async function rankPlan(run: RankingRun, a: RankInput, sizedRoutes: Route[]): Promise<ModelResult | RankedPlan | FallbackBandUnadmitted> {
  const { cfg, clock } = run.deps;
  const protocol = run.protocol;
  const { snapshot, key, parsed, canonical, billed, bodyRead, requestKey, excluded } = a;
  // Keep the full comparison population for utility evidence, never for a session, probe or permit.
  const routes = excluded.length === 0 ? sizedRoutes : [...sizedRoutes, ...excluded];
  // The route order, and the head's permit asked for beside admission (2.4: steps 3 and 4 in parallel).
  // A conversation whose tool calls a route's upstream issued goes back to that issuer: only the issuer takes its
  // own ids back (tool-ids.ts).
  run.admitting.admission = "ranking";
  // The formula ranks the routes the constraints excluded with the others, and names them.
  // A vendor's block on a supplier's upstream account (D4), for this request's client and tool shape: a
  // supplier whose gate holds it off goes after every supplier that does not. Read before the targets, which
  // skip a route the block would refuse anyway. Admission only orders: a supplier whose gate is
  // unproven with its re-test lease free keeps its place, and an attempt sent there takes the lease.
  run.routing.pattern = { client: run.client.client ?? "", tools: canonical.tools.length > 0 || canonical.hasHostedTools };
  // OpenCode 2's own agent turn, sent as the client wrote it: what a route of its API does with it is a
  // result of the coding-agent check (`opencode_agent`). A User-Agent alone is no evidence of the prompt.
  run.facts.opencodeTurn = run.traffic !== null && run.facts.translation === null && opencodeAgent(run.client.client, run.client.clientVersion, canonical, parsed.value);
  run.facts.turnThinking = run.facts.opencodeTurn ? agentThinking(canonical.protocol, parsed.value) : null;
  run.facts.asksWrite1h = billed().cacheWrite1h;
  // The steering, the session and issuer targets and the plan order are inference.rs `steer`, `order_plan` and
  // `settle_head` (plan-order.ts, area `plan-order`), under the customer's layered preference: its order goes
  // first and turns the targets and the due probe off.
  const issued = await issuerRoutes(run, sizedRoutes);
  run.facts.issuedRoutes = issued ?? new Set();
  const preference = planPreference<Route>(run.routing.preference);
  // Ranking passes over a route resting after a failure as its endpoint shard holds the rest (rests.ts
  // `shardRestView`; gateway.md 13 #22), as the server's ranking passes a resting route over.
  const rests = await shardRestView(run.deps.shardRests, routes, run.facts.stream === true, clock(), cfg.endpointReportMs, snapshot.version, run.rankRegionOf);
  const rankedAt = clock();
  // Whether the request has a feed is intake's verdict (`rankingFeedAt`), never this ranking's own clock: a base current
  // at intake that crossed CONFIG_ALERT_AGE_MS since is still read (Z17, lane-1: `base_stale`, `waited_ms` null).
  const feedAt = rankingFeedAt(run);
  const stream = run.facts.stream === true;
  const policy = snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY;
  const utilityRoutes = utilityRoutesOf(snapshot, routes, rankedAt, stream, run.rankRegionOf, feedAt);
  // What this ranking reads of each route's estimate, which a buffered attempt it chooses records (r29).
  noteEstimates(run.routing.estimates, routes, utilityRoutes, stream, run.rankRegionOf);
  if (!utilityRoutes.feedAvailable && run.routing.checksUnapplied === null && asksFeedChecks(run.routing.routingParams, true)) checksUnapplied(run, snapshot, feedAt);
  // The session's live record in the isolate's store (docs/utility-routing.md "Sessions"), and its provider's route
  // as this request sees it: a candidate of the model at all, through the customer's filters, its circuit, its rest,
  // the constraints and the price cap, and its price against the record's.
  const sessions = run.deps.sessions ?? isolateSessions(cfg);
  const record = run.routing.session === null ? null : sessions.get(key.workspaceId, run.routing.session.key, rankedAt, policy.sessionIdleMs);
  const sessionDeclined = record !== null && run.routing.session !== null && isSessionDeclined(sessions, key.workspaceId, run.routing.session.key, record);
  // Single decline signal per draw (2026-12-19):
  // - `"off"` (default): legacy `DeclineMemory` `drawFactors` on every draw (byte-identical to `main`).
  // - `"redraw_only"`: fresh draws keep `DeclineMemory` `drawFactors`; declined-session redraws use `SoftCapacity` only.
  // - `"all"`: `SoftCapacity` `declineRates` only on every draw (`DeclineMemory` never read).
  const congestionMode = resolveCongestionMode(cfg.routingCongestionMode);
  const congestionActive = isCongestionModeActive(congestionMode, sessionDeclined);
  const drawFactors = congestionActive ? null : (run.deps.declines ?? isolateDeclines()).factors(routes.map((r) => r.record), rankedAt);
  const declineRates = congestionActive ? (run.deps.softCapacity ?? isolateSoftCapacity()).declineRates(routes.map((r) => r.record), rankedAt) : null;
  const observedWorkload = snapshot.routing?.observedWorkloads?.get(canonical.model) ?? null;
  const hasCrossProtocol = run.facts.mixedPool !== null && routes.some((r) => r.record.protocol !== protocol);
  const strict: UtilityAsk = {
    params: rankedParams(run),
    policy,
    seed: run.routing.session === null || sessionDeclined ? requestKey : sessionSeed(run.routing.session.key),
    // For client sessions, reuse the UTC-hour-bucketed seed precomputed once in `serve-model.ts` so all entry replicas
    // roll identically within an hour (avoiding cross-replica prompt-cache splits) while long-lived sessions re-roll
    // each hour; non-client sessions and declined redraws use `requestKey` (active `sessionHit` never explores).
    exploreSeed: requestExploreSeed(run, requestKey, rankedAt, sessionDeclined),
    nowMs: rankedAt,
    sessionHit: false,
    reference: snapshot.routing?.referencePrices.get(canonical.model) ?? null,
    contextTokens: snapshot.models[canonical.model]?.window ?? null,
    generative: true,
    floorIsPreset: presetFloor(run) !== null,
    ...(run.routing.nitro ? { nitro: true } : {}),
    ...(hasCrossProtocol ? { clientProtocol: protocol } : {}),
    ...(run.facts.requestBytes > 0 ? { requestBytes: run.facts.requestBytes } : {}),
    ...(observedWorkload === null ? {} : { observedWorkload }),
    ...(run.routing.routingStated.workload ? { explicitWorkload: true } : {}),
    ...(congestionMode === "off"
      ? drawFactors === null
        ? {}
        : { drawFactors }
      : congestionActive
        ? {
            congestionMode,
            sessionDeclined,
            ...(declineRates === null ? {} : { declineRates }),
          }
        : {
            congestionMode,
            sessionDeclined: false,
            ...(drawFactors === null ? {} : { drawFactors }),
          }),
  };
  // The preset's own floor alone leaves this model no route (`relaxedAsk`; a floor the request states never relaxes): the
  // first pass refuses the model as before and notes it, and the second pass, which runs only when the whole request
  // would otherwise be refused, ranks it with the floor relaxed (intake.ts; docs/utility-routing.md "Constraints and the
  // price cap"). Every read of the ask below, the session's route, the formula, the shares and a refit's, judges alike.
  const relaxed = run.routing.routingStated.minAvailability ? null : relaxedAsk(strict, utilityRoutes, rests, rankedAt);
  // While a route meets the preset's floor as it is, apply the policy's availability band to all routes (`presetBandAsk`).
  const ask = run.routing.relaxFloor && relaxed !== null ? relaxed : presetBandAsk(strict, presetFloor(run), utilityRoutes, rests, rankedAt);
  run.routing.floorRelaxed = ask === relaxed && relaxed !== null ? { floor: relaxed.params.minAvailability!, limit: strict.params.minAvailability! } : null;
  if (run.routing.floorRelaxed !== null) floorRelaxedLine(run, canonical.model, run.routing.floorRelaxed);
  // A previous session can have been lost to a constraint, not to the client's preference.
  // Keep the full evidence for that explanation, but only a sized route can win affinity.
  const last = goesLast(run, a, sizedRoutes, rankedAt);
  const behind = (endpointId: string) => last.has(endpointId) && sizedRoutes.some((r) => !last.has(r.record.endpointId));
  // If a `:nitro` session temporarily pinned a standard route while accelerated supply was down or degraded,
  // upgrade back to accelerated supply only when a non-open, non-resting accelerated candidate passes all
  // preset/request constraints AND the `:nitro` closeness bounds (shared `nitroHasUpgradeLead`).
  const nitroUpgrade =
    run.routing.nitro &&
    record !== null &&
    !isNitroRouteTier(routeTierOf(sizedRoutes.find((r) => r.record.endpointId === record.endpointId)?.record ?? {})) &&
    nitroHasUpgradeLead(sizedRoutes, utilityRoutes, ask, rests, rankedAt, stream, run.rankRegionOf);
  const prior = record === null ? null : sessionRoute(run, snapshot, canonical.model, record, routes, utilityRoutes, ask, rests, rankedAt, sessionDeclined || behind(record.endpointId) || nitroUpgrade);
  // Nor does a session stay on a route that did not prove the reasoning its request asks for while one that did can serve: its
  // circuit closed, not resting, within the constraints and the price cap (the price guard has left its routes out already),
  // and not one the request tries last.
  const canServe = new Set(utilityRoutes.routes.filter((u) => !u.open && rests(u.key, rankedAt) === undefined && passesConstraints(u, ask, utilityRoutes)).map((u) => u.endpointId));
  const proves = (r: Route) => provesReasoning(r.record, stream) && canServe.has(r.record.endpointId) && !behind(r.record.endpointId);
  // A `:nitro` request asked for speed itself, so that stands before this preference, as the customer's own order does.
  const wantsReasoning = !run.routing.nitro && prefersReasoning(canonical);
  const sessionServes = sizedRoutes.some((r) => r.record.endpointId === record?.endpointId && (!wantsReasoning || provesReasoning(r.record, stream) || !sizedRoutes.some(proves)));
  const route = prior?.passes && !sessionServes ? { ...prior, passes: false } : prior;
  const hitTarget = record !== null && route !== null && sessionRedraw(record, route, run.routing.routingParams.workload) === null ? record.endpointId : null;
  // The session's provider goes back in the session's place (cache affinity's before r17); the steering skips it when
  // a block holds its supplier off, and the session then re-draws for that.
  run.routing.operatorLocked = operatorLockOf(parsed) !== null;
  const steered = steering(sizedRoutes, preference, modelBlockGates(run, canonical.model), () => hitTarget, issued, run.routing.session?.kind ?? null, run.routing.operatorLocked);
  const blocked = record !== null && sizedRoutes.some((r) => r.record.endpointId === record.endpointId && steered.blocked.has(r.record.operator));
  const session = sessionState(run.routing.preference.affinityAllowed(), run.routing.session !== null, record, route, run.routing.routingParams.workload, blocked);
  run.routing.sessionProvider = record?.endpointId ?? null;
  run.routing.sessionEstablishedAt = record?.establishedAt ?? null;
  run.routing.sessionHit = session.kind === "hit";
  // Do not refresh the session TTL before an attempt actually commits or answers: a pre-dial decline or skipped route
  // must never extend a dead pin (`commit` and `endAttempt` refresh once the pinned route serves). Suppress random
  // exploration during cross-band capacity fallback so fallback bands strictly prefer the cheapest/best route first.
  run.routing.utilityAsk = { ...ask, sessionHit: run.routing.sessionHit || run.routing.crossBandFallback };
  // A ModelTrace fingerprint probe is no recovery probe (its shard leases it none, @gray/endpoint `acquireExempt`): it
  // takes no lease of this isolate either, which would keep the route's probe from the request it is for.
  const probe = !run.caller.fingerprintCheck;
  let ranking = await rankUtility(snapshot, sizedRoutes, utilityRoutes, run.routing.utilityAsk, requestKey, rankedAt, rests, stream, probe, run.rankRegionOf, feedAt);
  // The preset's own floor and another constraint both leave no route: the refusal names the other one (`floorHidesRefusal`).
  if (floorHidesRefusal(ranking, relaxed, run.routing.routingStated.minAvailability)) {
    const again = await rankUtility(snapshot, sizedRoutes, utilityRoutes, unflooredAsk(run.routing.utilityAsk), requestKey, rankedAt, rests, stream, probe, run.rankRegionOf, feedAt);
    if (!again.ok) ranking = again;
  }
  const weightOf = (rankKey: string) => {
    const r = utilityRoutes.routes.find((x) => x.key === rankKey);
    return r === undefined ? 1 : routePreferenceOf(policy, r, rankedAt);
  };
  const endpointOf = (rankKey: string) => utilityRoutes.routes.find((r) => r.key === rankKey)?.endpointId ?? rankKey;
  // The formula left no route (a constraint, the price cap, no reference price): this model fails as the customer's
  // filters fail it, and a model listed next may still serve (docs "Constraints and the price cap", T21). The record
  // says what the request ranked by, the routes entering the constraints and each they excluded, as for a model the
  // formula ranked, and keeps nothing of an earlier model's ranking (the server's `ranking_refused`; review
  // r17-gateway-5 finding 33).
  if (!ranking.ok) {
    if (run.routing.crossBandFallback) return { kind: "fallback_unadmitted" };
    if (relaxed !== null && run.facts.privatePoolId === null) noteRelaxable(run, true);
    run.routing.routingEvidence = {
      preset: run.routing.routingParams.preset,
      policyVersion: policy.version,
      snapshotVersion: snapshot.version,
      feed: utilityRoutes.feedAvailable ? rankedFeed(snapshot, feedAt) : null,
      session,
      sessionKeyPresent: run.routing.session !== null,
      sessionEndpoint: record?.endpointId ?? null,
      formulaFirst: null,
      utility: ranking.utility.evidence,
    };
    run.routing.eligibleRoutes = ranking.utility.evidence.candidates;
    run.admitting.skippedRoutes.push(...constraintSkips(ranking.utility.evidence, endpointOf));
    run.admitting.routingCandidates = [];
    run.admitting.headReason = null;
    run.admitting.recoveryProbeEndpoint = null;
    // The routing record's facts (request-routing.ts): what the formula refused the model for.
    run.routing.routingFacts = modelRoutingFacts(run, snapshot, canonical.model, routes, utilityRoutes, stream, { refused: formulaRefusal(ranking.utility) });
    // The pool's fallback cap binding is the pool's answer, final as its other refusals are (serve-model.ts
    // `refusedByPool`): no later model is tried. Otherwise the model fails as the customer's filters fail it.
    const capped = fallbackCapRefusal(run, ranking.utility);
    if (capped !== null) return { kind: "response", response: refuse(run, capped, "ranking") };
    return unserved(run, utilityRefusal(ranking.utility, canonical.model)!, "ranking");
  }
  run.routing.rankingBaseAgeMs = rankingBaseAge(snapshot, rankedAt, feedAt);
  run.routing.ranked = rankedWith(snapshot, rankedAt, feedAt);
  // The head the formula's unselected share moved first is named so (review r17-gateway-5 finding 34).
  const formulaOrder = orderedOf(ranking.result);
  // The customer's own order and `:nitro` stand before Gray's preference for reasoning, and the routes tried last stay last before it.
  const preferred = preference.ordered || run.routing.nitro ? formulaOrder.order : reasoningFirst(formulaOrder.order, canonical, (id) => sizedRoutes.find((r) => r.record.endpointId === id)?.record);
  const order = { ...formulaOrder, order: putLast(preferred, last), unselected: unselectedOf(ranking.utility, utilityRoutes) };
  // The group the dispatches' points name (`rankingPoints`): lane inference tags `lane-<env>`, as apis.ts does, so
  // the `route_refusal` and `ranking_dispatch` points tell lane traffic apart.
  const routingRegion = run.lane !== null ? `lane-${cfg.deployEnv}` : REST_EGRESS_REGION;
  run.routing.routingGroup = JSON.stringify([canonical.model, protocol, routingRegion, run.facts.stream === true, run.deps.region]);
  // The due probe goes first for a request that could choose it; the one permitted failover goes to an independent
  // operator, never a steered supplier's; a recovery probe goes only at the head.
  // The routes the preset's own floor alone left out, relaxed or not (screened out at pricing, `excluded`), are admitted
  // beside the kept ones: only a relay's decline, which says nothing of availability, sends there, and only within the
  // admitted bound (`price_above_bound`). A floor the request states leaves its routes out for good (`presetFloor`).
  const floorOut = presetFloor(run) === null || (excluded.length === 0 && !drawsExploration(run.routing.utilityAsk)) ? [] : presetFloorAlone(routes, ranking.kept, run.routing.utilityAsk, utilityRoutes, stream, run.rankRegionOf);
  const admitted = admitDispatch(run, snapshot, routes, [...ranking.kept, ...floorOut]);
  const keptIds = new Set(ranking.kept.map((r) => r.record.endpointId));
  const kept = admitted.filter((r) => keptIds.has(r.record.endpointId));
  const afterDecline = floorOut.map((out) => admitted.find((r) => r.record.endpointId === out.record.endpointId)).filter((r): r is AdmittedRoute<Route> => r !== undefined);
  // A workspace an account shard just refused for balance takes no recovery probe before its own admission (unfunded.ts):
  // its likely 402 would hold the half-open route's one probe from a paying request until then.
  const unfunded = run.facts.privatePoolId === null && (run.deps.unfunded ?? isolateUnfunded()).marked(key.workspaceId, clock());
  const probeLeases = routeProbeLeases(snapshot, clock(), kept, run.facts.stream === true, run.rankRegionOf, feedAt, { ceilingMs: cfg.endpointProbeCeilingSeconds * 1000, paused: (key, at) => warmCarryPaused(sessions, key, at) });
  const leases = unfunded || !probe ? withoutNewProbes(probeLeases) : probeLeases;
  const ordered = await orderPlan<AdmittedRoute<Route>>(order, new Map(kept.map((r) => [r.record.endpointId, r])), steered, preference, leases, clock(), requestKey);
  await run.routing.heldProbe.hold(ordered.leased, leases, requestKey);
  // Why the plan's head is first and the probe it leased, for the record (docs/utility-routing.md "Evidence"), as the
  // server's admission logs them, also for a request refused from here on: a refit or a later model ranks again and
  // says so again. The shard's first permit decides only when every candidate was open and the plan put no probe
  // first (`dispatchOne`, the first attempt).
  run.admitting.headReason = ordered.headReason;
  run.admitting.recoveryProbeEndpoint = ordered.leased;
  run.admitting.planProbe = ordered.leased;
  // Every candidate open: each route of the order is a recovery trial or the probe the ranking leased itself.
  run.admitting.planAllOpen = ordered.leased === null && order.order.every((id) => order.trials.includes(id) || id === order.leased);
  const plan = ordered.routes;
  // What the request ranked by (record.rs Routing `evidence`, docs/utility-routing.md "Evidence"): the request's
  // preset, the snapshot's policy version, the feed of the isolate's ranking base, the session. A model the customer
  // listed next is ranked again, and the record keeps the last ranking's, as the server's.
  const formula = ranking.utility?.ok === true ? ranking.utility : null;
  run.routing.routingEvidence = {
    preset: run.routing.routingParams.preset,
    policyVersion: policy.version,
    snapshotVersion: snapshot.version,
    feed: utilityRoutes.feedAvailable ? rankedFeed(snapshot, feedAt) : null,
    session,
    sessionKeyPresent: run.routing.session !== null,
    sessionEndpoint: record?.endpointId ?? null,
    formulaFirst: formula === null ? (order.order[0] ?? null) : formula.order[0] === undefined ? null : endpointOf(formula.order[0]),
    utility: formula?.evidence ?? null,
  };
  // The routes entering the constraints: the formula's count, else every eligible route; and each model the request
  // ranked adds the routes its constraints excluded to those dispatch passed over, as the server's record does (its
  // `ranking`; review r17-gateway-5 blocker 29).
  run.routing.eligibleRoutes = formula?.evidence.candidates ?? routes.length;
  if (formula !== null) run.admitting.skippedRoutes.push(...constraintSkips(formula.evidence, endpointOf));
  // The candidates the record names (docs/utility-routing.md "Evidence"): the formula's, in the plan's order, each
  // with the plan's reasons for it, as the server's admission names them; without the formula's evidence, the
  // ranker's.
  const spilloverKeys = new Set(formula?.evidence.spillover?.keys ?? []);
  const routeProtocolOf = (rankKey: string) => utilityRoutes.routes.find((r) => r.key === rankKey)?.protocol ?? protocol;
  const translatedEndpoints = new Set(routes.filter((r) => r.record.protocol !== protocol).map((r) => r.record.endpointId));
  run.admitting.routingCandidates =
    formula === null
      ? candidatesOf(ranking.result, ordered.steeredRoutes, translatedEndpoints)
      : utilityCandidates(
          formula.evidence,
          plan.map((r) => rankKeyOf(r.record, stream, rankRegion(run, r.record))),
          endpointOf,
          (rankKey) => utilityRoutes.routes.find((r) => r.key === rankKey)?.summary?.ttftCount ?? 0,
          run.routing.routingParams.ttftPercentile,
          (rankKey) =>
            planReasons(rankKey, endpointOf(rankKey), {
              session: steered.sessionTarget,
              probe: ordered.leased,
              // Only while it is the plan's head: a probe, an order or a steer may put another route first.
              unselected: ordered.headReason === "unselected" ? (formula.order[0] ?? null) : null,
              named: (id) => plan.some((r) => r.record.endpointId === id && preference.position(r) !== undefined),
              steered: ordered.steeredRoutes,
              weight: weightOf(rankKey),
              drawFactor: drawFactors?.get(endpointOf(rankKey)) ?? 1,
              spillover: spilloverKeys.has(rankKey),
              declineRate: declineRates?.get(endpointOf(rankKey)) ?? 0,
              translated: routeProtocolOf(rankKey) !== protocol,
            }),
        );
  // The routing record's facts (request-routing.ts): the plan, the session record ranked with (its provider's supplier
  // by its endpoint's operator, none once the snapshot no longer names it) and each formula candidate's first-choice share.
  const sessionOperator = record === null ? null : (routes.find((r) => r.record.endpointId === record.endpointId)?.record.operator ?? snapshot.routes.find((r) => r.endpointId === record.endpointId)?.operator ?? null);
  run.routing.routingFacts = modelRoutingFacts(run, snapshot, canonical.model, routes, utilityRoutes, stream, {
    plan: plan.map((r) => rankKeyOf(r.record, stream, rankRegion(run, r.record))),
    session: record === null ? null : sessionFactsOf(record, sessionOperator, route?.prices ?? null),
    shares: formula === null ? new Map() : sharesOf(ask, utilityRoutes, formula.evidence),
    relaxed: run.routing.floorRelaxed !== null,
  });
  // Every route rests or cools down (ranking left them all out for it): the client is told the soonest one may
  // serve, as the server's admission tells it when ranking leaves no route (`recovery_refusal`). A request that takes no
  // probe is refused so where one is due too; nothing says when that probe will have closed the circuit.
  if (plan.length === 0 && (ranking.result.cooldownUntilMs !== undefined || ranking.result.awaitedProbeUntilMs !== undefined || (!probe && order.due.length > 0))) {
    if (run.routing.crossBandFallback) return { kind: "fallback_unadmitted" };
    const excludedKeys = new Set((formula?.evidence.routes ?? []).filter((e) => e.excludedBy !== null).map((e) => e.key));
    for (const r of routes) {
      const key = rankKeyOf(r.record, stream, rankRegion(run, r.record));
      if (excludedKeys.has(key)) continue;
      const resting = rests(key, rankedAt) !== undefined;
      run.admitting.skippedRoutes.push({
        endpointId: r.record.endpointId,
        reason: resting ? "resting" : "circuit",
        ...(resting ? { protocol: r.record.protocol } : {}),
      });
    }
    return unserved(run, withPriceOverflowGuidance(recoveryRefusal(ranking.result.cooldownUntilMs, ranking.result.awaitedProbeUntilMs, clock()), run.routing.priceOverflowExcluded), "ranking");
  }
  run.routing.steeredAway = steered.blocked;
  run.routing.steeredKinds = ordered.steers;
  const head = plan[0] ?? null;
  const answerBudget = run.facts.stream ? Math.min(cfg.upstreamHeaderMs, requestDeadline(run, bodyRead) - clock()) : requestDeadline(run, bodyRead) - clock();
  // F2 hooks-5: a lane request asks for the head's permit only after its relay policy allows the
  // route (inside `otherOperator`, design v2 §C.5), so a blocking module never makes its endpoint
  // shard lease a permit and hand it back. The main lane keeps asking beside admission.
  // The workspace's home region, before any permit is asked for: a snapshot without it refuses the request.
  const home = workspaceHome(snapshot, key.workspaceId);
  // Nor does it ask the head's permit beside admission: dispatch asks one once it is admitted. Nor does a ModelTrace
  // fingerprint probe: refused at once by admission, it would be answered while the place it asked for is still to come,
  // and its permit is the root's word that the route's circuit is closed now (2026-12-19).
  const headPermit = head === null || run.lane !== null || unfunded || !probe ? null : acquire(run, head, requestKey, bodyRead, answerBudget, { first: true });
  return { routes: sizedRoutes, plan, kept, afterDecline, head: headPermit, home };
}

/**
 * The request asked for a check that reads the feed and its ranking has none to read (no ranking base, one past
 * CONFIG_ALERT_AGE_MS, or one without the roots' records, after the wait intake.ts `refreshedRanking` made): the checks
 * are not made, and the request is served as before. Said once per request: the `routing_checks_unapplied` line, its
 * point (sinks.ts `rankingPoints`) and the record's `checks: "unapplied"` (request-routing.ts `routingRecord`).
 */
function checksUnapplied(run: RankingRun, snapshot: GatewaySnapshot, nowMs: number): void {
  const reason = feedUnavailableReason(snapshot, nowMs) ?? "base_missing";
  run.routing.checksUnapplied = reason;
  const line = { level: "warn", event: "routing_checks_unapplied", request_id: run.requestId, reason, waited_ms: run.routing.rankingWaitMs };
  emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "warn" });
}

/**
 * The model's ranking relaxed its preset's own floor (`relaxedAsk`): said once per ranking that did, as a `notify` alert
 * (workers/alerts catalog: requests are served, below the floor the preset asks for), beside its point (sinks.ts
 * `rankingPoints`) and the record's `checks: "relaxed"` (request-routing.ts `routingRecord`).
 */
function floorRelaxedLine(run: RankingRun, model: string, relaxed: { readonly floor: number; readonly limit: number }): void {
  const line = { level: "alert", event: "routing_floor_relaxed", request_id: run.requestId, model, preset: run.routing.routingParams.preset, floor: relaxed.floor, limit: relaxed.limit };
  emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "error" });
}

/**
 * The routing record's facts of the model being served (request-routing.ts `routingFactsOf`; the server's
 * `record_facts`): a generation API's, its routes as the formula read them (`u`) with their offers' regions.
 */
export function modelRoutingFacts(
  run: RankingRun,
  snapshot: GatewaySnapshot,
  model: string,
  routes: readonly Route[],
  u: UtilityRoutes,
  stream: boolean,
  outcome: Pick<Parameters<typeof routingFactsOf>[0], "plan" | "session" | "shares" | "refused" | "relaxed">,
): RoutingFacts {
  return routingFactsOf({
    api: "generation",
    params: rankedParams(run),
    stated: run.routing.routingStated,
    modeSource: run.routing.routingModeSource,
    policy: snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY,
    reference: snapshot.routing?.referencePrices.get(model) ?? null,
    contextTokens: snapshot.models[model]?.window ?? null,
    routes: u.routes,
    regionOf: (key) => routes.find((r) => rankKeyOf(r.record, stream, rankRegion(run, r.record)) === key)?.record.serviceRegion ?? null,
    eligible: routes.length,
    feedAvailable: u.feedAvailable,
    ...(run.facts.mixedPool !== null && routes.some((r) => r.record.protocol !== run.protocol) ? { clientProtocol: run.protocol } : {}),
    ...outcome,
  });
}

/**
 * The routing record's facts of a model the request's own provider preference left no route (`preferenceRefusedFacts`).
 * Such a request never ranks, so without a feed its record says `checks: "unapplied"` (request-routing.ts) while neither
 * the `routing_checks_unapplied` line nor its point counts it: those are said by a ranking (`checksUnapplied`).
 */
export function preferenceRefusedFactsOf(run: RankingRun, snapshot: GatewaySnapshot, model: string, filtered: Parameters<typeof preferenceRefusedFacts>[0]["filtered"]): RoutingFacts {
  return preferenceRefusedFacts({
    api: "generation",
    params: run.routing.routingParams,
    stated: run.routing.routingStated,
    modeSource: run.routing.routingModeSource,
    policy: snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY,
    reference: snapshot.routing?.referencePrices.get(model) ?? null,
    contextTokens: snapshot.models[model]?.window ?? null,
    feedAvailable: feedAvailable(snapshot, rankingFeedAt(run)),
    filtered,
  });
}

/**
 * The routing record's facts of a model its private pool refused before any of its routes was compared
 * (`poolRefusedFacts`): the record then says what the request stated and that no route was compared, and its
 * `pool_refusal` (`run.routing.poolRefusal`) says why.
 */
export function poolRefusedFactsOf(run: RankingRun, snapshot: GatewaySnapshot, model: string): RoutingFacts {
  return poolRefusedFacts({
    api: "generation",
    params: run.routing.routingParams,
    stated: run.routing.routingStated,
    modeSource: run.routing.routingModeSource,
    policy: snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY,
    reference: snapshot.routing?.referencePrices.get(model) ?? null,
    contextTokens: snapshot.models[model]?.window ?? null,
    feedAvailable: feedAvailable(snapshot, rankingFeedAt(run)),
  });
}

/**
 * Returns the live session-pinned endpoint id that the default 1.5× failover price guard should preserve so an active
 * conversation keeps its serving route and prompt cache when another route cuts its price mid-session
 * (docs/utility-routing.md "Sessions"; OD-270).
 *
 * Returns null when:
 * - there is no explicit conversation/cache session (`kind === "key"` has no prompt cache or session pin),
 * - there is no live session record, it declined (`isSessionDeclined`), or it was established while the price guard
 *   was off (`isSessionUnguarded`, preventing an overflow failover from bypassing subsequent guarded or `capped` turns),
 * - the pinned route is not among live admitted `routes` or its circuit is currently open,
 * - or the pinned route's own workload cost rose above its established session prices (which redraws the session anyway).
 */
export function pinnedSessionEndpointForPriceGuard(
  run: Pick<RankingRun, "deps" | "facts" | "routing" | "rankRegionOf">,
  snapshot: GatewaySnapshot,
  workspaceId: string,
  routes: readonly Route[],
): string | null {
  const session = run.routing.session;
  if (session === null || session.kind === "key") return null;
  const sessions = run.deps.sessions ?? isolateSessions(run.deps.cfg);
  const now = run.deps.clock();
  const idle = (snapshot.routing?.policy ?? DEFAULT_ROUTING_POLICY).sessionIdleMs;
  const record = sessions.get(workspaceId, session.key, now, idle);
  if (record === null) return null;
  if (isSessionDeclined(sessions, workspaceId, session.key, record)) return null;
  if (isSessionUnguarded(sessions, workspaceId, session.key, record)) return null;
  const pinned = routes.find((r) => r.record.endpointId === record.endpointId);
  if (pinned === undefined) return null;
  const currentPrice = routePrice(pinned.rate);
  if (currentPrice.meter !== "tokens") return null;
  const workload = run.routing.routingParams.workload;
  const currentCost = workloadCost(currentPrice, workload);
  const establishedCost = workloadCost({ meter: "tokens", ...record.prices }, workload);
  if (!Number.isFinite(currentCost) || !Number.isFinite(establishedCost) || currentCost > establishedCost) return null;
  if (utilityRoutesOf(snapshot, [pinned], now, run.facts.stream === true, run.rankRegionOf, rankingFeedAt(run)).routes[0]?.open === true) return null;
  return record.endpointId;
}

/**
 * The session provider's route as this request sees it (docs/utility-routing.md "Sessions", `SessionRouteState`): a
 * candidate while the model has a serving route there of a tier the request admits, admitted while the customer's
 * filters and the request's pricing kept it among `routes`, with its circuit, its rest and the constraints as the
 * formula reads them (`u`, `ask`), and its customer prices now; null when the model has no route there any more
 * (`gone`). An attempt's failure there is not known at admission: a re-draw for it is none.
 */
export function sessionRoute(run: RankingRun, snapshot: GatewaySnapshot, model: string, record: SessionRecord, routes: readonly Route[], u: UtilityRoutes, ask: UtilityAsk, rests: RestView, nowMs: number, failedHere = false): SessionRouteState | null {
  const id = record.endpointId;
  if (!snapshot.routes.some((r) => r.endpointId === id && r.model === model && routeServes(r.expiresAt, nowMs) && (run.facts.privatePoolId !== null || tierAdmitted(run.routing.preference, r)))) return null;
  const route = routes.find((r) => r.record.endpointId === id);
  const utility = u.routes.find((r) => r.endpointId === id);
  return {
    candidate: true,
    admitted: route !== undefined,
    passes: utility !== undefined && passesConstraints(utility, ask, u),
    failedHere,
    circuitOpen: utility?.open === true,
    resting: utility !== undefined && rests(utility.key, nowMs) !== undefined,
    prices: route === undefined ? null : { input: route.rate.input, output: route.rate.output, cacheRead: route.rate.cacheRead ?? null },
  };
}

/**
 * The parameters a model is ranked with: the request's, except that a request resolved into a group (`privatePoolId`)
 * that states no `min_availability` of its own is ranked without its preset's floor. A group's few routes see little
 * traffic, so one failure kept a route under the preset's floor with no decay (`floorAvail`, the dark pool red-team
 * note on low-traffic lock-in), and the group has no public route to fall back on. A floor the request states stands.
 */
export function rankedParams(run: Pick<RankingRun, "facts" | "routing">): RankingRun["routing"]["routingParams"] {
  const params = capped(run);
  if (run.facts.privatePoolId === null || run.routing.routingStated.minAvailability || params.minAvailability === null) return params;
  return { ...params, minAvailability: null };
}

/**
 * The request's params with its `max_price_multiple` capped at its pool's fallback price cap when its pool let it go
 * public (`poolFallbackCap`): the lower of the two, so the public route it is served by costs at most the cap. The one
 * price filter (@gray/routing `max_price_multiple`) applies it; there is no second.
 */
function capped(run: Pick<RankingRun, "routing">): RankingRun["routing"]["routingParams"] {
  const params = run.routing.routingParams;
  const cap = run.routing.poolFallbackCap;
  if (cap === null || (params.maxPriceMultiple !== null && params.maxPriceMultiple <= cap.multiple)) return params;
  return { ...params, maxPriceMultiple: cap.multiple };
}

/**
 * The pool's answer to a fallback its price cap left no public route for, when the cap is what bound: no lower cap of
 * the request's own (that one answers as the customer's filter, 400). Null otherwise.
 */
function fallbackCapRefusal(run: RankingRun, result: Parameters<typeof utilityRefusal>[0]): ApiError | null {
  const cap = run.routing.poolFallbackCap;
  if (cap === null || result.ok) return null;
  const own = run.routing.routingParams.maxPriceMultiple;
  if (own !== null && own <= cap.multiple) return null;
  if (result.constraint === "max_price_multiple") return poolFallbackCapRefused(run, cap.poolId, "fallback_price_cap", cap.multiple);
  if (result.constraint === "reference_price_unavailable") return poolFallbackCapRefused(run, cap.poolId, "fallback_no_reference", cap.multiple);
  return null;
}
