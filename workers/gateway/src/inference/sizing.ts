/**
 * The hold's size (`InferenceRun`, inference.ts): the pricing options of a set of routes, the hold sized over the routes
 * the request can afford, a lane relay's append reserve, a stack relay's output cap, and what a refit learns from an
 * admission's refusal.
 */
import type { AdmitRefusal } from "@gray/account";
import type { LimitBucket } from "@gray/config/gateway";
import { isMaintenanceRefusal } from "@gray/config/maintenance";
import { ApiError } from "@gray/errors";
import {
  type DebtTerms,
  type Hold,
  type KeySpend,
  MIN_AFFORDABLE_OUTPUT_TOKENS,
  type ModelLimits,
  type RateBound,
  Room,
  type Sizing,
  type Unserved,
  accountInDebt,
  defaultMaxOutput,
  holdBounds,
  includeRate,
  insufficientBalance,
  keySpendLimit,
  rateBound,
  sizeReservation,
} from "@gray/holds";
import { DEFAULT_MAX_TOTAL_BYTES, type LaneProtocol } from "@gray/lane";
import { type CanonicalRequest, PromptUnits, type Protocol, RESERVED_PROMPT_OVERHEAD_TOKENS, type RequestedPricingFeatures, SERVER_TOOL_INPUT_TOKENS_PER_USE } from "@gray/protocol";
import { billedInputOf } from "../billed.ts";
import { admissionUnavailable, admitRateRefusal, freeDisconnectRefusal, keyTaken } from "../key-rate.ts";
import { appendReserveTokens } from "../lane/hooks.ts";
import { maintenanceError } from "../maintenance-mode.ts";
import { stackCapOf } from "../lane/stack-document.ts";
import { type Priced as PricedRoutes, type PricingOptions, type Route, capable, holdRateOf, outputOverhead, priceRoutes, pricingRefusalError, promptOverhead, routeToolReserveMicrousd } from "../routes.ts";
import type { GatewaySnapshot, RouteRecord } from "../snapshot.ts";
import { isolateServerToolGaps } from "../tool-gaps.ts";
import { relayOf } from "./attempt-pure.ts";
import { type CoverSizing, pricedOf } from "./hold-cover.ts";
import type { MaterializeResult } from "./mixed-translation.ts";
import { estimatedTranslatedInputTokens, inputTokenBound } from "./request-body.ts";
import { type StackPeerRun, stackPlan } from "./stack-peer.ts";
import { stackRoute } from "./stack-routes.ts";
import { pricedAtMsOf, type RunCore } from "./state.ts";

/** What sizing.ts needs of the run beyond its state: the steps of other sections it calls. */
export interface SizingRun extends StackPeerRun {}

/** Pricing options for `priceRoutes`: requested service tier / hosted tools, conservative hold upper bound, and expected input token estimate. */
export function pricingOptionsFor(
  run: SizingRun,
  snapshot: GatewaySnapshot,
  model: string,
  records: readonly RouteRecord[],
  units: PromptUnits | null,
  features: RequestedPricingFeatures,
  compacts: boolean,
  upstreamProto: Protocol,
  estimatedInputTokens?: bigint,
): PricingOptions {
  // A tool the vendor runs (search, fetch, code execution, remote MCP) adds its results to the billed input: an allowance
  // per use it may run on top of the body (`serverToolAllowance`).
  const bodyBound = inputTokenBound(run, units);
  const inputBound = boundWithTools(run, bodyBound, features);
  let inputUpperBound: bigint | undefined;
  if (inputBound !== undefined) {
    const extra = BigInt(run.facts.toolIds?.resolution.extraBytes ?? 0);
    let maxPrompt = RESERVED_PROMPT_OVERHEAD_TOKENS;
    for (const r of records) {
      const p = r.promptOverheadTokens === null ? RESERVED_PROMPT_OVERHEAD_TOKENS : BigInt(r.promptOverheadTokens);
      if (p > maxPrompt) maxPrompt = p;
    }
    const laneExtra = run.lane !== null ? BigInt(appendReserveTokens(DEFAULT_MAX_TOTAL_BYTES)) : 0n;
    const passes = compacts ? 2n : 1n;
    inputUpperBound = (inputBound + extra + maxPrompt + laneExtra) * passes;
  }
  const session = run.facts.privatePricingSession;
  return {
    pricedAtMs: pricedAtMsOf(run),
    features,
    inputUpperBound,
    ...(estimatedInputTokens === undefined ? {} : { estimatedInputTokens }),
    modelLongContextThreshold: snapshot.models[model]?.longContextThreshold,
    ...(session !== null ? { customerRateOverride: session.customerRate() } : {}),
  };
}

/**
 * What a request's vendor-run tools add to its input bound: `SERVER_TOOL_INPUT_TOKENS_PER_USE` for each use it allows
 * (`RequestedPricingFeatures.serverToolUses`), and what a web fetch's `max_content_tokens` states above it
 * (`serverToolStatedExtra`). The hold never prices more input than the model's window (@gray/holds `holdBounds`), so a
 * request allowing many uses holds at most the window.
 */
export function serverToolAllowance(features: RequestedPricingFeatures): bigint {
  return BigInt(features.serverToolUses) * SERVER_TOOL_INPUT_TOKENS_PER_USE + BigInt(features.serverToolStatedExtra ?? 0);
}

/**
 * The input bound with what the vendor's tools may add, or undefined, as for any input nothing bounds (the hold is then
 * the model's window), once the workspace's answers have left ServerToolGaps' day uncharged. A stated
 * `max_content_tokens` is no exception: it does not bound a PDF, so only the day bounds what such answers leave.
 */
function boundWithTools(run: SizingRun, bodyBound: bigint | undefined, features: RequestedPricingFeatures): bigint | undefined {
  if (bodyBound === undefined) return undefined;
  if (features.serverToolUses > 0) {
    const workspace = run.caller.key?.workspaceId;
    if (workspace !== undefined && (run.deps.serverToolGaps ?? isolateServerToolGaps()).spent(workspace, run.deps.clock())) return undefined;
  }
  return bodyBound + serverToolAllowance(features);
}

/**
 * Framing-size cushion (in body-bound tokens = UTF-8 bytes) added to the temporary hold ONLY when a mixed-protocol
 * pool retains routes across >= 2 protocols, so pre-commit failover from a native or translated head to another
 * protocol with slightly larger JSON framing (e.g. `open_ai_chat` -> `open_ai_responses`) fits inside the admitted
 * hold without under-holding. Returns 0n for all single-protocol pools.
 */
export function mixedProtocolInputSlack(run: SizingRun, routes: readonly Route[], bodyBound: bigint | undefined): bigint {
  if (run.facts.mixedPool === null || bodyBound === undefined) return 0n;
  const first = routes[0]?.record.protocol;
  if (first === undefined) return 0n;
  let multi = false;
  for (let i = 1; i < routes.length; i += 1) {
    if (routes[i]!.record.protocol !== first) {
      multi = true;
      break;
    }
  }
  if (!multi) return 0n;
  const pct = bodyBound / 8n;
  return pct > 256n ? pct : 256n;
}

/** A sizing, the routes it covers, and what a hold of some of them alone would be sized from (hold-cover.ts). */
export interface SizedRoutes {
  readonly sizing: Sizing;
  readonly routes: Route[];
  readonly bound: RateBound;
  readonly toolReserve: bigint;
  readonly cover: CoverSizing;
}

/**
 * `size_reservation`, leaving out the routes whose larger declared allowance, tool reserve, or conservative hold rate
 * is what the request cannot afford (the server's refit over `lighter` routes; extended 2026-12-23 so a balance or
 * key-spend refusal drops routes whose hold rate exceeds the available budget and keeps only the narrowed route set).
 */
export function size(
  run: SizingRun,
  snapshot: GatewaySnapshot,
  canonical: CanonicalRequest,
  candidates: number,
  routes: Route[],
  bound: RateBound,
  toolReserve: bigint,
  room: Room,
  keySpend: KeySpend,
  units: PromptUnits | null,
  billed: () => ReturnType<typeof billedInputOf>,
  compacts: boolean,
  upstreamProto: Protocol,
  terms: DebtTerms,
  reprice?: (records: readonly RouteRecord[]) => PricedRoutes,
  estimatedInputTokens?: bigint,
  suppressRefusal = false,
): SizedRoutes | Unserved {
  const info = snapshot.models[canonical.model] ?? {};
  const big = (v: number | undefined) => (v === undefined ? undefined : BigInt(v));
  const stated: ModelLimits = { window: big(info.window), maxOutput: big(info.maxOutput), longestOutput: big(info.longestOutput) };
  const largest = big(snapshot.largestWindow);
  // A tool the vendor runs adds its results to the billed input (Gemini `toolUsePromptTokenCount`, Anthropic and OpenAI
  // search, fetch and MCP results): the body's bound plus an allowance per use (`serverToolAllowance`), at most the window.
  const bodyBound = inputTokenBound(run, units);
  const inputBound = boundWithTools(run, bodyBound, run.settlement.pricingFeatures);
  const inputChained = run.facts.translation === null && run.admitting.continuationSizing?.kind === "parent_bound";
  const extra = BigInt(run.facts.toolIds?.resolution.extraBytes ?? 0);
  const passes = compacts ? 2n : 1n;
  const effectiveCandidates = BigInt(candidates) * passes;
  const feeBps = run.facts.privatePricingSession !== null ? 0 : (run.facts.privatePoolFeeBps ?? run.deps.cfg.platformFeeBps);
  const hasRoom = room.balance !== undefined || room.key !== undefined;
  const nowMs = BigInt(run.deps.clock());
  const makeRouteHold = (rRoute: Route, rBilled: ReturnType<typeof billedInputOf>, routeTool: bigint, rInputBound: bigint | undefined, rCap: number | undefined): Hold => {
    const rBound = includeRate(rateBound(rBilled), holdRateOf(rRoute), rRoute.record.cacheTtlAsRequested);
    const rPrompt = rRoute.record.promptOverheadTokens === null ? RESERVED_PROMPT_OVERHEAD_TOKENS : BigInt(rRoute.record.promptOverheadTokens);
    const rOutput = BigInt(rRoute.record.outputOverheadTokens ?? 0);
    const rReserve = laneAppendReserve(run, [rRoute]);
    const rReqCap = stackRequestedCap(run, [rRoute], rCap, snapshot.models);
    return {
      requestedCap: rReqCap,
      outputCandidates: effectiveCandidates,
      outputAllowance: rOutput,
      promptAllowance: rPrompt,
      bound: rBound,
      limits: { ...stated, routeOutputCap: routeOutputCap([rRoute]) },
      ceiling: run.settlement.ceiling,
      inputTokens: rInputBound === undefined ? undefined : rInputBound + extra + rReserve,
      inputChained,
      passes,
      expected: terms.mode === "expected" ? { warmTokens: 0n, readRate: rBound.cacheRead, outputQuantile: terms.outputQuantile } : undefined,
      toolCost: routeTool,
    };
  };
  const exactMixedRefusal = (curRoutes: readonly Route[], curTools: readonly bigint[]): Unserved | null => {
    const pool = run.facts.mixedPool;
    if (pool === null || run.facts.translation !== null) return null;
    const matCache = new Map<Protocol, MaterializeResult>();
    const evaluated: { readonly hold: Hold; readonly cost: bigint; readonly available: boolean }[] = [];
    for (let i = 0; i < curRoutes.length; i += 1) {
      const r = curRoutes[i]!;
      let rUnits = units;
      let rBodyBound = bodyBound;
      let rInputBound = inputBound;
      let rCap = canonical.max_output_tokens ?? undefined;
      let rRoute = r;
      let rBilled = pool.billedFor(r.record.protocol);
      let available = true;
      if (r.record.protocol !== run.protocol) {
        let mat = matCache.get(r.record.protocol);
        if (mat === undefined) {
          mat = pool.materialize(run, r.record.protocol);
          matCache.set(r.record.protocol, mat);
        }
        if (!mat.ok || !capable(r.record, mat.translation.contract, false)) {
          available = false;
        } else {
          rBilled = pool.billedFor(r.record.protocol);
          if (mat.cap !== canonical.max_output_tokens) rCap = mat.cap ?? undefined;
          const tBound = mat.units?.bodyBound();
          if (rBodyBound !== undefined && (tBound === undefined || tBound > rBodyBound)) {
            rUnits = mat.units;
            rBodyBound = inputTokenBound(run, rUnits);
            rInputBound = boundWithTools(run, rBodyBound, run.settlement.pricingFeatures);
            const repricedOne = priceRoutes(
              [r.record],
              rBilled,
              feeBps,
              run.routing.preference.maxPrice,
              pricingOptionsFor(
                run,
                snapshot,
                canonical.model,
                [r.record],
                rUnits,
                run.settlement.pricingFeatures,
                compacts,
                r.record.protocol,
                estimatedTranslatedInputTokens(run, mat.translation.contract),
              ),
            );
            if (repricedOne.ok && repricedOne.routes.length > 0) rRoute = repricedOne.routes[0]!;
          }
        }
      }
      const rHold = makeRouteHold(rRoute, rBilled, curTools[i]!, rInputBound, rCap);
      evaluated.push({ hold: rHold, cost: routeHoldMicrousd(rHold, room, true), available });
    }
    const viable = evaluated.filter((e) => e.available);
    const poolToCheck = viable.length > 0 ? viable : evaluated;
    let best: { readonly cost: bigint; readonly err: Unserved } | null = null;
    for (const entry of poolToCheck) {
      const rSized = sizeReservation(entry.hold, room, true, keySpend, largest, nowMs);
      const err = "error" in rSized ? rSized : shortFundsError(rSized, room, keySpend, nowMs);
      if (err === null) continue;
      const isFunds = err.error.status === 402 || err.error.status === 429;
      if (
        best === null ||
        (isFunds && best.err.error.status !== 402 && best.err.error.status !== 429) ||
        (isFunds === (best.err.error.status === 402 || best.err.error.status === 429) && entry.cost < best.cost)
      ) {
        best = { cost: entry.cost, err };
      }
    }
    return best?.err ?? null;
  };
  for (;;) {
    // The lane's append reserve (design v2 §C.4, M5; F2 D2): the relay may add up to the largest
    // selection its accepted templates allow to the forwarded body, and the vendor bills those tokens,
    // so the hold covers them or a large append turns a successful answer into an uncharged
    // `usage_exceeds_bound`. The number is per relay, and which of the candidate routes serves is
    // decided after the hold, so the hold takes the largest of the candidates: every attempt is then
    // covered, whichever relay the policy step allows. A relay with no accepted policy reserves
    // nothing and is passed over (D7); an empty append list costs the same as the whole allowance.
    const reserve = laneAppendReserve(run, routes);
    const prompt = promptOverhead(routes, RESERVED_PROMPT_OVERHEAD_TOKENS);
    const output = outputOverhead(routes);
    const routeTools = routes.map((r) => routeToolReserveMicrousd(r, run.settlement.pricingFeatures, feeBps));
    const maxRouteTool = routeTools.reduce((a, b) => (b > a ? b : a), 0n);
    const heavierPrompt = routes.some((r) => (r.record.promptOverheadTokens === null ? RESERVED_PROMPT_OVERHEAD_TOKENS : BigInt(r.record.promptOverheadTokens)) < prompt);
    const heavierOutput = routes.some((r) => BigInt(r.record.outputOverheadTokens ?? 0) < output);
    const heavierTool = routeTools.some((t) => t < maxRouteTool);
    const lighterOverhead = heavierPrompt || heavierOutput || heavierTool;
    const canShedForFunds = hasRoom && routes.length > 1;
    const checkFunds = lighterOverhead || canShedForFunds;
    // The cap Gray writes goes into the body before a route is picked, so it is the smallest any candidate declares.
    const limits: ModelLimits = { ...stated, routeOutputCap: routeOutputCap(routes) };
    const hold: Hold = {
      requestedCap: stackRequestedCap(run, routes, canonical.max_output_tokens ?? undefined, snapshot.models),
      outputCandidates: effectiveCandidates,
      outputAllowance: output,
      promptAllowance: prompt,
      bound,
      limits,
      ceiling: run.settlement.ceiling,
      // The originals an attempt puts back for the request's handles lengthen the body the issuer
      // is sent, a token per byte as the bound counts the body (inference.rs `extra_bytes`), and a
      // lane relay's appends lengthen it again (`reserve`).
      inputTokens: inputBound === undefined ? undefined : inputBound + extra + reserve + mixedProtocolInputSlack(run, routes, bodyBound),
      inputChained,
      passes,
      // Debt mode (debtTerms, @gray/holds): H's output at q, its input as the bound holds it (P = 0, no warm prefix).
      expected: terms.mode === "expected" ? { warmTokens: 0n, readRate: bound.cacheRead, outputQuantile: terms.outputQuantile } : undefined,
      toolCost: toolReserve,
    };
    const sized = sizeReservation(hold, room, checkFunds, keySpend, largest, nowMs);
    if (!("error" in sized) && !(checkFunds && sized.heldBack)) {
      if (hasRoom) {
        const shortErr = shortFundsError(sized, room, keySpend, nowMs);
        if (shortErr !== null) {
          if (!suppressRefusal && run.facts.mixedPool !== null && run.facts.translation === null && routes.some((r) => r.record.protocol !== run.protocol)) {
            const mixedErr = exactMixedRefusal(routes, routeTools);
            if (mixedErr !== null) return mixedErr;
          }
          return shortErr;
        }
      }
      return { sizing: sized, routes, bound, toolReserve, cover: coverSizing(run, hold, inputBound === undefined ? undefined : inputBound + extra, sized.heldOutput, routes, routeTools) };
    }
    if ("error" in sized && !checkFunds) {
      if (
        hasRoom &&
        !suppressRefusal &&
        (sized.error.status === 402 || sized.error.status === 429) &&
        run.facts.mixedPool !== null &&
        run.facts.translation === null &&
        routes.some((r) => r.record.protocol !== run.protocol)
      ) {
        const mixedErr = exactMixedRefusal(routes, routeTools);
        if (mixedErr !== null) return mixedErr;
      }
      return sized;
    }

    let nextRoutes: Route[] | null = null;
    if (canShedForFunds) {
      const fullFit: Route[] = [];
      const cappedFit: Route[] = [];
      const costs: bigint[] = [];
      const minCosts: bigint[] = [];
      for (let i = 0; i < routes.length; i += 1) {
        const r = routes[i]!;
        const routeBilled = run.facts.mixedPool !== null ? run.facts.mixedPool.billedFor(r.record.protocol) : bound.billed;
        const rHold = makeRouteHold(r, routeBilled, routeTools[i]!, inputBound, canonical.max_output_tokens ?? undefined);
        const rSized = sizeReservation(rHold, room, true, keySpend, largest, nowMs);
        costs.push(routeHoldMicrousd(rHold, room));
        minCosts.push(routeHoldMicrousd(rHold, room, true));
        if (!("error" in rSized)) {
          if (!rSized.heldBack) fullFit.push(r);
          else if (rHold.requestedCap === undefined) cappedFit.push(r);
        }
      }
      if (fullFit.length > 0 && fullFit.length < routes.length) {
        nextRoutes = fullFit;
      } else if (fullFit.length === 0 && cappedFit.length > 0 && cappedFit.length < routes.length) {
        nextRoutes = cappedFit;
      } else if (fullFit.length === routes.length || (fullFit.length === 0 && cappedFit.length === routes.length && "error" in sized)) {
        // Every surviving route individually fits, yet their combined component-wise max bound (or multi-protocol
        // input slack) exceeded room: drop the dearest route(s) (or the last route on an exact tie) so `routes.length`
        // strictly shrinks.
        const maxCost = costs.reduce((a, b) => (b > a ? b : a), 0n);
        const cheaper = routes.filter((_r, i) => costs[i]! < maxCost);
        nextRoutes = cheaper.length > 0 ? cheaper : routes.slice(0, -1);
      } else if (fullFit.length === 0 && cappedFit.length === 0) {
        // No individual route fits `room`: compare at each route's minimum useful output (`min(defaultCap,
        // MIN_AFFORDABLE_OUTPUT_TOKENS)` when no cap is stated, or the stated cap otherwise) so 402/429 reports the
        // lightest route's real required hold. On a mixed pool with unmaterialized translations, evaluate translated
        // protocols at their materialized body size so the reported amount is never lower than what retry accepts.
        if (!suppressRefusal && run.facts.mixedPool !== null && run.facts.translation === null && routes.some((r) => r.record.protocol !== run.protocol)) {
          const mixedErr = exactMixedRefusal(routes, routeTools);
          if (mixedErr !== null) return mixedErr;
        }
        const minCost = minCosts.reduce((a, b) => (b < a ? b : a), minCosts[0]!);
        const cheapest = routes.filter((_r, i) => minCosts[i]! === minCost);
        if (cheapest.length > 0 && cheapest.length < routes.length) {
          nextRoutes = cheapest;
        } else if ("error" in sized) {
          if (!lighterOverhead) return sized;
        } else {
          return shortFundsError(sized, room, keySpend, nowMs) ?? { sizing: sized, routes, bound, toolReserve, cover: coverSizing(run, hold, inputBound === undefined ? undefined : inputBound + extra, sized.heldOutput, routes, routeTools) };
        }
      } else if (!lighterOverhead) {
        // Every route fits at a lowered cap and the combined hold succeeded within room: keep all routes.
        return "error" in sized ? sized : { sizing: sized, routes, bound, toolReserve, cover: coverSizing(run, hold, inputBound === undefined ? undefined : inputBound + extra, sized.heldOutput, routes, routeTools) };
      }
    }

    if (nextRoutes === null) {
      nextRoutes = routes.filter((r, i) => {
        const p = r.record.promptOverheadTokens === null ? RESERVED_PROMPT_OVERHEAD_TOKENS : BigInt(r.record.promptOverheadTokens);
        const o = BigInt(r.record.outputOverheadTokens ?? 0);
        const t = routeTools[i]!;
        return !((heavierPrompt && p === prompt) || (heavierOutput && o === output) || (heavierTool && t === maxRouteTool));
      });
      // If routes were heaviest along orthogonal dimensions so dropping all of them at once emptied the pool,
      // shed whichever dimension contributes the largest excess micro-USD across the remaining routes.
      if (nextRoutes.length === 0) {
        const promptOf = (r: Route) => (r.record.promptOverheadTokens === null ? RESERVED_PROMPT_OVERHEAD_TOKENS : BigInt(r.record.promptOverheadTokens));
        const outputOf = (r: Route) => BigInt(r.record.outputOverheadTokens ?? 0);
        const minTool = routeTools.reduce((a, b) => (b < a ? b : a), maxRouteTool);
        const minPrompt = routes.reduce((a, r) => (promptOf(r) < a ? promptOf(r) : a), prompt);
        const minOutput = routes.reduce((a, r) => (outputOf(r) < a ? outputOf(r) : a), output);
        const dims: { readonly excess: bigint; readonly filter: () => Route[] }[] = [];
        if (heavierTool) dims.push({ excess: maxRouteTool - minTool, filter: () => routes.filter((_r, i) => routeTools[i]! < maxRouteTool) });
        if (heavierPrompt) {
          dims.push({
            excess: ((prompt - minPrompt) * bound.input * passes) / 1_000_000n,
            filter: () => routes.filter((r) => promptOf(r) < prompt),
          });
        }
        if (heavierOutput) {
          dims.push({
            excess: ((output - minOutput) * bound.output * effectiveCandidates) / 1_000_000n,
            filter: () => routes.filter((r) => outputOf(r) < output),
          });
        }
        dims.sort((a, b) => (b.excess > a.excess ? 1 : b.excess < a.excess ? -1 : 0));
        for (const dim of dims) {
          const kept = dim.filter();
          if (kept.length > 0) {
            nextRoutes = kept;
            break;
          }
        }
      }
    }
    if (nextRoutes.length === 0 || nextRoutes.length >= routes.length) {
      return { error: new ApiError(503, "supplier_quote_unavailable"), nextModel: true };
    }
    routes = nextRoutes;
    const keptRecords = routes.map((r) => r.record);
    const repriced =
      reprice !== undefined
        ? reprice(keptRecords)
        : priceRoutes(
            keptRecords,
            billed(),
            feeBps,
            run.routing.preference.maxPrice,
            pricingOptionsFor(run, snapshot, canonical.model, keptRecords, units, run.settlement.pricingFeatures, compacts, upstreamProto, estimatedInputTokens),
          );
    // No route of the model is left at a price the request can afford: the model's refusal.
    if (!repriced.ok) return { error: pricingRefusalError(repriced, { model: canonical.model, maxPriceSources: run.routing.preferenceSettingSources.maxPrice }), nextModel: true };
    routes = repriced.routes;
    bound = repriced.bound;
    toolReserve = repriced.toolReserve;
  }
}

/**
 * Returns the exact `402` or `429 key_spend_limit` refusal for `sized` when `room` is still short of its hold, or
 * `null` when `sized` fits `room`. Used after narrowing to the cheapest route(s) so explicit-cap refusals report
 * the cheapest route's required hold rather than the merged multi-route pool bound.
 */
function shortFundsError(sized: Sizing, room: Room, keySpend: KeySpend, nowMs: bigint): Unserved | null {
  const m = sized.priced.bound(sized.heldOutput);
  const expected = sized.priced.expected(sized.heldOutput);
  const short = room.shortHold(m, expected);
  if (short === undefined) return null;
  if (short.source === "balance") {
    const held = room.held(m, expected);
    return { error: insufficientBalance(held, short.room, undefined, held < m), nextModel: false };
  }
  const limit = keySpend.limitMicrousd === undefined ? undefined : { amount: keySpend.limitMicrousd, period: keySpend.limitPeriod };
  return { error: keySpendLimit(keySpend.resetMs, limit, { left: short.room, needed: m }, nowMs), nextModel: false };
}

/**
 * Single-route hold cost (micro-USD) against `room`, used to rank routes during a balance or key-limit refit:
 * - `minOutput === false`: full-cap cost (used to drop the dearest route when every route fits individually).
 * - `minOutput === true`: minimum useful output cost (`min(defaultCap, MIN_AFFORDABLE_OUTPUT_TOKENS)` when no cap
 *   is stated, or the stated cap otherwise), used when no route fits so `402`/`429` picks the route with the
 *   lowest minimum hold.
 */
function routeHoldMicrousd(hold: Hold, room: Room, minOutput = false): bigint {
  const bounds = holdBounds(hold);
  const priced = pricedOf(hold);
  if (bounds === undefined || priced === undefined) return hold.ceiling;
  const fullCap = bounds.statedOutput ?? defaultMaxOutput(hold.limits) ?? hold.limits.window ?? MIN_AFFORDABLE_OUTPUT_TOKENS;
  const cap = minOutput && hold.requestedCap === undefined && fullCap > MIN_AFFORDABLE_OUTPUT_TOKENS ? MIN_AFFORDABLE_OUTPUT_TOKENS : fullCap;
  const m = priced.bound(cap);
  if (room.balance === undefined) return m;
  const held = room.held(m, priced.expected(cap));
  return minOutput && room.key !== undefined && held <= room.balance ? m : held;
}

/** What `routes` add to a hold, each on its own: read once, at the sizing, so that a relay's policy that changes later moves no hold. */
function coverSizing(run: SizingRun, hold: Hold, ownTokens: bigint | undefined, heldOutput: bigint, routes: readonly Route[], tools: readonly bigint[]): CoverSizing {
  return {
    hold: { ...hold, inputTokens: ownTokens },
    heldOutput,
    parts: routes.flatMap((route, i) =>
      route.record.protocol !== run.protocol
        ? []
        : [
            {
              endpointId: route.record.endpointId,
              rate: holdRateOf(route),
              ttlAsRequested: route.record.cacheTtlAsRequested,
              promptAllowance: promptOverhead([route], RESERVED_PROMPT_OVERHEAD_TOKENS),
              outputAllowance: outputOverhead([route]),
              appendReserve: laneAppendReserve(run, [route]),
              toolCost: tools[i]!,
            },
          ],
    ),
  };
}

/**
 * The smallest output cap the routes declare (`RouteRecord.maxOutputTokens`, a mapping's `max_output_tokens`), which a
 * request that states no limit is sent with at most (@gray/holds `defaultMaxOutput`); unset when none declares one.
 */
export function routeOutputCap(routes: readonly Route[]): bigint | undefined {
  let least: number | undefined;
  for (const r of routes) {
    const cap = r.record.maxOutputTokens;
    if (cap !== undefined && Number.isSafeInteger(cap) && cap >= 1 && (least === undefined || cap < least)) least = cap;
  }
  return least === undefined ? undefined : BigInt(least);
}

/** What a hold covers of the input at `route` beside the request's own body: the hidden prompt, its relay's appends and the tool ids put back. */
export function inputAllowance(run: RunCore, route: Route): bigint {
  return promptOverhead([route], RESERVED_PROMPT_OVERHEAD_TOKENS) + laneAppendReserve(run, [route]) + BigInt(run.facts.toolIds?.resolution.extraBytes ?? 0);
}

/**
 * The largest append reserve of the lane relays among `routes`, in prompt tokens (F2 D2): each
 * relay's own number from its accepted bundle (`LanePolicyRecord.appendReserveTokens`), and none
 * for a route that is not a lane relay. The hold needs a number before the serving relay is known,
 * and this one covers every candidate.
 */
export function laneAppendReserve(run: RunCore, routes: readonly Route[]): bigint {
  const lane = run.lane;
  if (lane === null) return 0n;
  let largest = 0;
  for (const route of routes) {
    const relayId = relayOf(route);
    if (relayId === null) continue;
    if (stackRoute(run, route.record)) {
      // A stack relay's appends are its config's (S18), which lives on its stack VM, where egress bounds total
      // appends at `DEFAULT_MAX_TOTAL_BYTES` (8 KiB). The entry (the only lane that routes a stack route) reserves
      // that ceiling, so admission holds cover the stack VM's appends.
      const protocol = route.record.protocol;
      if (protocol !== "anthropic_messages" && protocol !== "open_ai_chat" && protocol !== "open_ai_responses") continue;
      largest = Math.max(largest, appendReserveTokens(DEFAULT_MAX_TOTAL_BYTES));
      continue;
    }
    const record = lane.policies.get(relayId);
    if (record === undefined) continue;
    if (record.appendReserveTokens > largest) largest = record.appendReserveTokens;
  }
  return BigInt(largest);
}

/**
 * The output cap the hold covers (`Hold.requestedCap`) for a stack relay's routes. Gray writes nothing
 * into a stack relay's body (S23). When the client states its own cap, egress S32
 * (`deploy/tee/egress/stack_check.go`) forbids raising the forwarded cap past the client's value (the
 * relay may keep it unchanged, even above the route's cap, or lower it to `1..min(cap.max, stated)`),
 * and settlement bounds billing at the client's cap (`OUTPUT_OVERRUN=charge_limit`, refusing reports
 * past the cap plus the route's output allowance uncharged). The hold therefore uses the client's
 * stated cap as-is (clamped to the context window by `holdBounds`, matching direct routes).
 *
 * When the request states no cap, the relay may insert its route's cap member up to `cap.max` (S18),
 * so the hold takes the largest candidate route cap. A route with no cap and a request with none leave
 * the hold at the model's whole output, which `admit` refuses when the hold cannot cover it;
 * `usage_exceeds_bound` stays the backstop at settlement. Other routes: the request's own.
 *
 * An entry reads no relay config (`stackPlan`), so it computes the cap the route's stack VM gives it the way the VM
 * does (`stack-document.ts` `stackCapOf`): the requested model's `longestOutput` in the snapshot, which the VM's
 * config service reads from the same signed snapshot. A model with none gives the VM's route no cap either, and the
 * request is held and refused as above.
 */
export function stackRequestedCap(run: SizingRun, routes: readonly Route[], stated: number | undefined, models: GatewaySnapshot["models"]): number | undefined {
  if (run.lane === null || stated !== undefined) return stated;
  let relay: number | undefined;
  for (const route of routes) {
    if (!stackRoute(run, route.record)) continue;
    const plan = stackPlan(run, route);
    if (!plan.ok) continue;
    // `stackPlan` is ok only for the three lane protocols.
    const cap = stackCapOf(route.record.protocol as LaneProtocol, models[route.record.model]?.longestOutput);
    if (cap !== null && (relay === undefined || cap.max > relay)) relay = cap.max;
  }
  return relay;
}

/**
 * The client's answer to an admission refusal, and what a refit may learn from it. `expected`: H when the admit sent one.
 * A short balance then held max(H, M - the discount the shard had left), which its refusal names (`exposureRoom`): the
 * answer states that amount, and the refit learns the discount room so it sizes at H, not M (docs/holds-debt-mode.md 3.5).
 */
export function admitRefusal(
  run: SizingRun,
  result: AdmitRefusal,
  m: bigint,
  keySpend: KeySpend,
  expected: bigint | undefined,
  bucket: LimitBucket | undefined,
): { error: ApiError; short: { source: "balance" | "key_spend_limit"; room: bigint; exposure?: bigint; resetMs?: bigint } | null } {
  switch (result.code) {
    case "insufficient": {
      const available = BigInt(result.available);
      const exposure = expected === undefined || result.exposureRoom === undefined ? undefined : BigInt(result.exposureRoom);
      if (exposure === undefined) return { error: insufficientBalance(m, available, undefined, false), short: { source: "balance", room: available } };
      const room = new Room();
      room.learn("balance", available, exposure);
      const held = room.held(m, expected);
      return { error: insufficientBalance(held, available, undefined, held < m), short: { source: "balance", room: available, exposure } };
    }
    case "key_limit": {
      const reset = result.resetAtMs === null ? undefined : BigInt(result.resetAtMs);
      const limit = keySpend.limitMicrousd === undefined ? undefined : { amount: keySpend.limitMicrousd, period: keySpend.limitPeriod };
      const error = keySpendLimit(reset, limit, { left: BigInt(result.remaining), needed: m, held: result.held === undefined ? undefined : BigInt(result.held) }, BigInt(run.deps.clock()));
      // Nothing left because the key's running requests hold the rest: no smaller hold fits, and a refit would answer
      // from its own sizing, which knows nothing of what is held (the limit read as reached, retry-after the period's end).
      if (result.remaining <= 0 && result.held !== undefined && result.held > 0) return { error, short: null };
      return { error, short: { source: "key_spend_limit", room: BigInt(result.remaining), ...(reset === undefined ? {} : { resetMs: reset }) } };
    }
    case "key_rate_limit":
      return { error: admitRateRefusal(result, bucket, run.deps.clock()), short: null };
    case "free_disconnect_throttled":
      return { error: freeDisconnectRefusal(result.retryAfterMs, run.deps.clock()), short: null };
    case "revoked":
      return { error: new ApiError(401, "api_key_revoked"), short: null };
    case "frozen":
      return { error: accountInDebt(BigInt(result.debt)), short: null };
    case "duplicate":
    case "conflict":
      return { error: keyTaken(result.running === true, false), short: null };
    case "unavailable":
      // The lane bridge's maintenance refusal (GRAY_MAINTENANCE): the maintenance answer, not a billing outage.
      if (isMaintenanceRefusal(result)) return { error: maintenanceError(), short: null };
      return { error: admissionUnavailable(result.quarantined === true), short: null };
    default:
      // `unknown_key` (the root has not got the key yet), `bad_request`, `moved` past its limit.
      return { error: admissionUnavailable(), short: null };
  }
}
