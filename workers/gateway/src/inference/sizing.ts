/**
 * The hold's size (`InferenceRun`, inference.ts): the pricing options of a set of routes, the hold sized over the routes
 * the request can afford, a lane relay's append reserve, a stack relay's output cap, and what a refit learns from an
 * admission's refusal.
 */
import type { AdmitRefusal } from "@gray/account";
import { isMaintenanceRefusal } from "@gray/config/maintenance";
import { ApiError } from "@gray/errors";
import { type DebtTerms, type Hold, type KeySpend, type ModelLimits, type RateBound, Room, type Sizing, type Unserved, accountInDebt, insufficientBalance, keySpendLimit, sizeReservation } from "@gray/holds";
import { DEFAULT_MAX_TOTAL_BYTES, type LaneProtocol } from "@gray/lane";
import { type CanonicalRequest, PromptUnits, type Protocol, RESERVED_PROMPT_OVERHEAD_TOKENS, type RequestedPricingFeatures, SERVER_TOOL_INPUT_TOKENS_PER_USE } from "@gray/protocol";
import { billedInputOf } from "../billed.ts";
import { admissionUnavailable, freeDisconnectRefusal, keyRateRefusal } from "../key-rate.ts";
import { appendReserveTokens } from "../lane/hooks.ts";
import { maintenanceError } from "../maintenance-mode.ts";
import { stackCapOf } from "../lane/stack-document.ts";
import { type Priced, type PricingOptions, type Route, outputOverhead, priceRoutes, pricingRefusalError, promptOverhead, routeToolReserveMicrousd } from "../routes.ts";
import type { GatewaySnapshot, RouteRecord } from "../snapshot.ts";
import { isolateServerToolGaps } from "../tool-gaps.ts";
import { relayOf } from "./attempt-pure.ts";
import { inputTokenBound } from "./request-body.ts";
import { type StackPeerRun, stackPlan } from "./stack-peer.ts";
import { stackRoute } from "./stack-routes.ts";
import { pricedAtMsOf } from "./state.ts";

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

/** `size_reservation`, leaving out the routes whose larger declared allowance or tool reserve is what the request cannot afford (the server's refit over `lighter` routes). */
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
  reprice?: (records: readonly RouteRecord[]) => Priced,
  estimatedInputTokens?: bigint,
): { sizing: Sizing; routes: Route[]; bound: RateBound; toolReserve: bigint } | Unserved {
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
  // The lane's append reserve (design v2 §C.4, M5; F2 D2): the relay may add up to the largest
  // selection its accepted templates allow to the forwarded body, and the vendor bills those tokens,
  // so the hold covers them or a large append turns a successful answer into an uncharged
  // `usage_exceeds_bound`. The number is per relay, and which of the candidate routes serves is
  // decided after the hold, so the hold takes the largest of the candidates: every attempt is then
  // covered, whichever relay the policy step allows. A relay with no accepted policy reserves
  // nothing and is passed over (D7); an empty append list costs the same as the whole allowance.
  const reserve = laneAppendReserve(run, routes);
  const passes = compacts ? 2n : 1n;
  const effectiveCandidates = BigInt(candidates) * passes;
  const feeBps = run.facts.privatePricingSession !== null ? 0 : (run.facts.privatePoolFeeBps ?? run.deps.cfg.platformFeeBps);
  for (;;) {
    const prompt = promptOverhead(routes, RESERVED_PROMPT_OVERHEAD_TOKENS);
    const output = outputOverhead(routes);
    const routeTools = routes.map((r) => routeToolReserveMicrousd(r, run.settlement.pricingFeatures, feeBps));
    const maxRouteTool = routeTools.reduce((a, b) => (b > a ? b : a), 0n);
    const heavierPrompt = routes.some((r) => (r.record.promptOverheadTokens === null ? RESERVED_PROMPT_OVERHEAD_TOKENS : BigInt(r.record.promptOverheadTokens)) < prompt);
    const heavierOutput = routes.some((r) => BigInt(r.record.outputOverheadTokens ?? 0) < output);
    const heavierTool = routeTools.some((t) => t < maxRouteTool);
    const lighter = heavierPrompt || heavierOutput || heavierTool;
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
    const sized = sizeReservation(hold, room, lighter, keySpend, largest, BigInt(run.deps.clock()));
    const failed = "error" in sized;
    if (!failed && !(lighter && sized.heldBack)) return { sizing: sized, routes, bound, toolReserve };
    if (failed && !lighter) return sized;
    let nextRoutes = routes.filter((r, i) => {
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

/**
 * The largest append reserve of the lane relays among `routes`, in prompt tokens (F2 D2): each
 * relay's own number from its accepted bundle (`LanePolicyRecord.appendReserveTokens`), and none
 * for a route that is not a lane relay. The hold needs a number before the serving relay is known,
 * and this one covers every candidate.
 */
export function laneAppendReserve(run: SizingRun, routes: readonly Route[]): bigint {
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
): { error: ApiError; short: { source: "balance" | "key_spend_limit"; room: bigint; exposure?: bigint } | null } {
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
      return { error, short: { source: "key_spend_limit", room: BigInt(result.remaining) } };
    }
    case "key_rate_limit":
      return { error: keyRateRefusal(result.limit, result.retryAfterMs, run.deps.clock()), short: null };
    case "free_disconnect_throttled":
      return { error: freeDisconnectRefusal(result.retryAfterMs, run.deps.clock()), short: null };
    case "revoked":
      return { error: new ApiError(401, "api_key_revoked"), short: null };
    case "frozen":
      return { error: accountInDebt(BigInt(result.debt)), short: null };
    case "duplicate":
    case "conflict":
      return { error: new ApiError(409, "request_already_admitted"), short: null };
    case "unavailable":
      // The lane bridge's maintenance refusal (GRAY_MAINTENANCE): the maintenance answer, not a billing outage.
      if (isMaintenanceRefusal(result)) return { error: maintenanceError(), short: null };
      return { error: admissionUnavailable(result.quarantined === true), short: null };
    default:
      // `unknown_key` (the root has not got the key yet), `bad_request`, `moved` past its limit.
      return { error: admissionUnavailable(), short: null };
  }
}
