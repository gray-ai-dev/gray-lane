/**
 * An answer's settlement (`InferenceRun`, inference.ts): its usage read and checked, the charge or the free delivery, the
 * modalities of a generated answer, a withheld settlement, and a refusal's release.
 */
import { settleWithRetry, type SettleInput, type HoldToken } from "@gray/account";
import type { ImageUsageUnsplit } from "@gray/config/gateway";
import { emitStructuredLog } from "@gray/config/wide-log";
import { type MediaRates as HoldMediaRates, tokenRates } from "@gray/holds";
import { type Json, get, isObject } from "@gray/json";
import { accrualId, evidenceHash, type EvidenceServiceTier } from "@gray/ledger-keys";
import { type Protocol, type ServiceTierName, type Settlement, HOSTED_TOOL_NAMES, UNFINISHED_EMPTY, attachHostedToolCallsToRawUsage, buildNativeUsageObject, clampTokensToBound, classifyUsageRefusal, gateReasoningTokens, outputModalities, reasoningTokens, resolveAppliedServiceTier, tokenSides, type ResponseBillingMeta } from "@gray/protocol";
import { isNitroRouteTier } from "@gray/routing";
import { routeTierOf } from "@gray/snapshot";
import { logDeliveredSettleFailed, logWithheld, overloadedBackgroundTiming, resolveWithheld, waitOverloadedDelay, withheldBilling, withheldTiming, type WithheldEnd } from "../withheld.ts";
import { evidenceFor, generationMediaEvidence, judgeEvidence } from "../evidence.ts";
import {
  type FinishError,
  cacheWriteUnsplitNote,
  chargedUsageNote,
  deliveredFree,
  finishCode,
  freeDeliveryCode,
  freeReasonOf,
  imageUnsplitAlert,
  priced,
  usageCounters as countersOfUsage,
} from "../image-usage.ts";
import { chargeSidesMismatch, customerTextRates, effectiveSupplierQuote, generationPriceOf, pricesModalities, priorityRouteKind, quoteLongContextThreshold, quoteTextRates, recordedSides, safeAmount, toolChargeOf, toolPricesOf, usageCost, usageCostParts, type TokenSides } from "../money.ts";
import type { SupplierQuote } from "../snapshot.ts";
import type { SettleCode, SettleOutcome } from "../relay.ts";
import { ERROR_DETAIL_BYTES, FREE_NO_USAGE, IMAGE_USAGE_UNSPLIT, MODEL_CHECK, bounded, type FreeReason } from "../sinks.ts";
import { usageRefusalEvent, type UsageOutcome } from "../usage-refusal.ts";
import { laneSafeLog } from "../lane/hooks.ts";
import { isolateServerToolGaps } from "../tool-gaps.ts";
import type { Attempt, Answering, SettleEnd } from "./types.ts";
import { type CappedHostedTool, REFUSED_AS, answerEndFailed, boundedHostedToolCalls, hostedToolBillingCapHeader, normalizeUnrequestedCacheWrite1h } from "./settle-pure.ts";
import { chargeUnavailableMode } from "./settlement-delivery.ts";
import { type AttemptRun, dropHeld, endAttempt } from "./attempt.ts";
import { type HoldRun, clientKeyRecord, listedRecord, releaseDetail, releaseHold, settleTiming, timing } from "./hold.ts";
import { checkBilledPrefix, recordBilledPrefix } from "./billed-prefix.ts";
import { inputAllowance } from "./sizing.ts";
import { laterSettlement, noteSettleRaiseFailed, noteSettleRaiseRecovered, raiseToSettle, type SettleRoom } from "./hold-cover.ts";
import { pricedAtMsOf } from "./state.ts";
import { storeToolIds } from "./tool-call-ids.ts";

/** Why a request ended without a charge when its model refused it in an answer of its own (inference.rs `MODEL_REFUSED`). */
export const MODEL_REFUSED = "model_refused";

/** The ledger's largest amount (i64): what a model check's usage may cost, since nothing was held to bound it. */
export const LEDGER_MAX = (1n << 63n) - 1n;

/**
 * Resolves both:
 * - `quoteTier`: which `quote.serviceTiers` sub-table prices this answer (`null` for standard routes AND for dedicated
 *   `tier: "fast" | "priority"` routes, whose base approved offer quote already carries the accelerated rate — never
 *   double-applying a tier lookup), and
 * - `servedTier`: the authoritative tier recorded on billing evidence (`FinalizationEvidence.service_tier`), customer
 *   receipts (`BillingReceipt.service_tier`), and response headers (`x-gray-service-tier`).
 */
function resolveSettledServiceTier(
  route: { readonly auth?: string; readonly tier?: string | null; readonly tag?: { readonly tier: string | null } | null; readonly quote: SupplierQuote },
  requestedTier: ServiceTierName | null,
  reportedTier: string | null,
  isPrivatePool = false,
): { readonly quoteTier: ServiceTierName | null; readonly servedTier: EvidenceServiceTier | null } {
  if (priorityRouteKind(route, requestedTier) === "dedicated_tier") {
    return { quoteTier: null, servedTier: "priority" };
  }
  const quoteTier = resolveAppliedServiceTier(requestedTier, reportedTier);
  if (quoteTier !== null) return { quoteTier, servedTier: quoteTier };
  if (!isPrivatePool) {
    const routeTier = routeTierOf(route);
    if (isNitroRouteTier(routeTier)) {
      return { quoteTier: null, servedTier: routeTier };
    }
  }
  return { quoteTier: null, servedTier: null };
}

/** What settle.ts needs of the run beyond its state: the steps of other sections it calls. */
export interface SettleRun extends HoldRun, AttemptRun {
  readonly upstreamProtocol: Protocol;
}

/**
 * Notes that the answer of `attempt` had its usage refused with `code` for `reason` (which counter was
 * missing, malformed, inconsistent or out of bounds, in Gray's own words and counts), the answer having
 * reported `rawUsage`, then `outcome`: on the attempt in the request log (`error_detail`, operators only)
 * and as a `gray.usage_refusal/1` event joined to the request by its id and the attempt's index
 * (inference.rs `note_usage`).
 */
export function noteUsage(run: SettleRun, attempt: Attempt, outcome: UsageOutcome, code: string, reason: string, rawUsage: Json | null): void {
  attempt.errorDetail = bounded(reason, ERROR_DETAIL_BYTES);
  const at = run.deps.clock();
  const route = attempt.route.record;
  run.io.sinks.serviceEvent(
    usageRefusalEvent(
      { startedMs: at, endedMs: at },
      {
        workspaceId: run.caller.key!.workspaceId,
        requestId: run.requestId,
        model: run.facts.model ?? route.model,
        protocol: run.upstreamProtocol,
        stream: run.facts.stream === true,
        endpointId: route.endpointId,
        providerWorkspaceId: route.operator,
        attemptIndex: attempt.index,
      },
      outcome,
      code,
      reason,
      rawUsage,
    ),
  );
}

/**
 * The answer's usage cannot be billed: the request fails uncharged with `code` (the release names
 * `reason`), and `why` is noted (`noteUsage`, outcome `refused`). Gray's own failure to record a charge
 * refuses no usage and is not noted here.
 */
export function usageRefused(run: SettleRun, attempt: Attempt, code: SettleCode, reason: string, why: string, rawUsage: Json | null): SettleOutcome {
  if (code === "billing_usage_invalid" && reason !== "usage_evidence_invalid") {
    attempt.usageRefusal = classifyUsageRefusal(run.upstreamProtocol, reason, why);
  }
  noteUsage(run, attempt, "refused", code, why, rawUsage);
  return { ok: false, code, reason, why };
}

/**
 * The client gets an answer its provider reported no usage for as it came (GRAY_USAGE_MISSING free, the
 * owner's rule of 2026-10-16; inference.rs `deliver_free`): nothing is charged, the hold goes back (its
 * release names `usage_missing`, and the request's record no error category, jobs projection.ts
 * DELIVERED_FREE_REASONS), the supplier is paid nothing, and the request is sent nowhere again. The
 * attempt is a success of the route that served it, never a supplier failure of its circuit (the caller ends it
 * so, and its permit goes back as @gray/endpoint's `FREE_DELIVERY` says), with `freeNoUsage`
 * (`Attempt.freeNoUsage`): one of the free deliveries the route's operations health counts,
 * `free_no_usage` (main 399b1ce7, 2f2c4177; the dispatch line's endpoint shards keep the count). The
 * request completes with `free_reason` `usage_missing` and `billing_outcome` `free`. Such an answer is no
 * traffic evidence of the route's health, since it proves no usage; this gateway records no traffic
 * evidence yet, and when it does, an audited violation on such an answer still asks for a check (main
 * d36f34ce, TrafficEvidence::delivered_free). `reason` says which usage was missing: the attempt's
 * `error_detail` and a `gray.usage_refusal/1` event with outcome `delivered_free` and the code it would
 * have failed with, `upstream_usage_missing`.
 *
 * The model APIs deliver an answer missing a counter they bill on the same way (main 30bb96c6): a route
 * of theirs calls this with the protocol's words for what was missing.
 */
export function settleUncharged(run: SettleRun, attempt: Attempt, reason: string, rawUsage: Json | null): void {
  deliverFree(run, attempt, FREE_NO_USAGE, "upstream_usage_missing", reason, rawUsage);
}

/**
 * `settleUncharged` for `freeReason` (`deliver_free_as`): an answer whose generated image its usage did not
 * count apart is delivered so too under IMAGE_USAGE_UNSPLIT free (`image_usage_unsplit`, its usage refusal
 * event coded the same), its supplier paid nothing.
 */
export function deliverFree(run: SettleRun, attempt: Attempt, freeReason: FreeReason, code: string, reason: string, rawUsage: Json | null): void {
  noteUsage(run, attempt, "delivered_free", code, reason, rawUsage);
  if (freeReason === IMAGE_USAGE_UNSPLIT) alertImageUnsplit(run, attempt, rawUsage ?? null, run.deps.cfg.imageUsageUnsplit);
  run.settlement.freeReason = freeReason;
  attempt.freeNoUsage = true;
  // No evidence of health, but a violation the live checks recorded on it in audit mode still asks for a check.
  if (run.facts.privatePoolId === null && run.traffic !== null && attempt.evidence !== undefined) run.traffic.deliveredFree(attempt.evidence, run.deps.clock());
  // A model check's answer counts in its route's health as a customer's would, and its record says it was a model check.
  if (run.caller.modelCheck) {
    checkDelivered(run);
    return;
  }
  const route = attempt.route.record;
  releaseHold(run, { reason: freeReason, detail: { why: bounded(reason, ERROR_DETAIL_BYTES), endpoint: route.endpointId, provider: route.operator, attempt: attempt.index } }, "free");
}

/**
 * A model check's answer is delivered (docs/model-authenticity-workflow.md, "Probes are not billed"): nothing was held
 * for it, so nothing is charged or released, its supplier accrues nothing and nothing goes for the chain; the request
 * is free, `free_reason` `model_check`, whatever its usage.
 */
export function checkDelivered(run: SettleRun): void {
  run.settlement.holdDecided = true;
  run.settlement.billing = "free";
  run.settlement.freeReason = MODEL_CHECK;
}

/**
 * An answer whose usage failed with `error` (inference.rs: the buffered settlement's and `finish_stream`'s
 * match on `delivered_free`): delivered free where `deliveredFree` says (`deliver_free_as`), else its usage
 * is refused uncharged (`usageRefused`), with the reason in Gray's words and counts.
 */
export function finishFailed(run: SettleRun, attempt: Attempt, error: FinishError, rawUsage: Json | null): SettleOutcome {
  // A model check has nothing to bill: an answer without usage is delivered, whatever USAGE_MISSING says.
  const free = deliveredFree(error, run.caller.modelCheck ? "free" : run.deps.cfg.usageMissing);
  if (free !== null) {
    deliverFree(run, attempt, freeReasonOf(free), freeDeliveryCode(free), error.reason, rawUsage);
    return { ok: true };
  }
  return usageRefused(run, attempt, finishCode(error), REFUSED_AS[error.kind], error.reason, rawUsage);
}

/**
 * Settles an answer whose usage the upstream reported: missing usage is delivered free
 * (`settleUncharged`) or, under GRAY_USAGE_MISSING refuse, refused; invalid usage, output over the
 * request's limit and a charge above the bound are refused uncharged, with the reason in Gray's words
 * and counts (`finishFailed`); otherwise the charge at the attempt's frozen rates goes to the account
 * shard with the ledger's evidence, and the call waits for its batch to commit. An answer whose end is its
 * chain's failure (`end`, @gray/protocol answer-end.ts) is refused before its usage is read, or, for a
 * buffered answer with no stop reason, once its usage shows no output (`answerEndFailed`).
 */
export async function settle(run: SettleRun, a: Answering, attempt: Attempt, settlement: Settlement, rawUsage: Json | null, end?: SettleEnd, billingMeta?: ResponseBillingMeta): Promise<SettleOutcome> {
  // The answer's last upstream byte is read: what follows (its tool-call id rows, a Responses bind) waits what the
  // post phase leaves (`RequestBudget`), and so do settle's own retries (`settleTiming`).
  run.budget.startPost();
  run.settlement.hostedToolBillingCap = null;
  const route = attempt.route;
  const earlyDisconnectPartial = end?.earlyDisconnectPartial === true;
  const estimatedInput = end?.estimatedInput === true;
  const estimatedOutput = end?.estimatedOutput === true;
  // A handle reaches the client only with its row: the answer's rows are stored before it is charged
  // or delivered free, and an answer whose rows cannot be stored fails, not charged (tool-ids.ts `store`).
  // On early client disconnect past drain, no final tool calls are being delivered.
  if (!earlyDisconnectPartial) {
    const stored = await storeToolIds(run);
    if (stored !== null) return stored;
  }
  // An entry settles a stack route's completed answer from the usage its stack VM read of it (`end.usage`,
  // docs/confidential-lane-stack-routing.md section 4.10): the request path's own reading of the same released
  // bytes must be that figure, and a completed answer whose two readings differ (or that has no `end`) is not
  // charged. On an early client disconnect (`earlyDisconnectPartial`), no `end.usage` exists because the stream
  // was cut mid-generation; entry settles its conservative lower-bound count over egress-attested `data` frames.
  if (!earlyDisconnectPartial && attempt.peer !== undefined && !attempt.peer.usageAgrees(rawUsage)) {
    return usageRefused(run, attempt, "billing_usage_invalid", "peer_usage_mismatch", "the answer's usage is not the usage its stack VM reported in the hop's end frame", rawUsage);
  }
  // An end no API of the vendor's has is the chain's failure whatever the usage says (@gray/protocol answer-end.ts).
  if (end?.failure !== undefined) return answerEndFailed(attempt, end.failure);
  if (settlement.kind === "missing") return finishFailed(run, attempt, { kind: "usage_missing", reason: settlement.reason }, rawUsage);
  if (settlement.kind === "invalid") return finishFailed(run, attempt, { kind: "upstream_usage", reason: settlement.reason }, rawUsage);
  if (settlement.kind === "output_over_limit") return finishFailed(run, attempt, { kind: "output_over_limit", reason: settlement.reason }, rawUsage);
  // A buffered answer with no stop reason and no output (its reasoning counted) is a relay's join of a stream cut short.
  if (end?.unfinished === true && settlement.tokens.output === 0n) return answerEndFailed(attempt, UNFINISHED_EMPTY);
  const streamReleased = end?.streamReleased === true;
  const privateSession = run.facts.privatePricingSession;
  if (privateSession !== null) {
    const built = await privateSession.buildSettlement({
      model: a.model,
      protocol: run.upstreamProtocol,
      clientProtocol: run.facts.translation === null ? null : run.protocol,
      route,
      tokens: settlement.tokens,
      asksWrite1h: run.facts.asksWrite1h,
      rawUsage,
      boundM: run.settlement.boundM,
      earlyDisconnectPartial,
      vendorToolClamp: clampsToHold(run, earlyDisconnectPartial, billingMeta) === "server_input",
      estimatedInput,
      requestId: run.requestId,
    });
    if (!built.ok) {
      if (built.earlyDisconnectZero) {
        return { ok: false, code: built.code, reason: built.reason, why: built.why };
      }
      return usageRefused(run, attempt, built.code, built.reason, built.why, built.rawUsage);
    }
    const usage = {
      input_tokens: Number(built.tokens.input),
      output_tokens: Number(built.tokens.output),
      cache_read_input_tokens: Number(built.tokens.cache_read),
      cache_write_input_tokens: Number(built.tokens.cache_write),
      cache_write_1h_input_tokens: Number(built.tokens.cache_write_1h),
    };
    const logUsage = earlyDisconnectPartial && estimatedInput ? { ...usage, cache_read_input_tokens: 0 } : usage;
    const estimatedNote = partialUsageNote(earlyDisconnectPartial, estimatedInput, estimatedOutput);
    if (run.caller.modelCheck) return checkAnswered(run, a, attempt, logUsage, built.rawUsage);
    if (estimatedNote !== null && attempt.usageNote == null) attempt.usageNote = estimatedNote;
    if (built.unclampedCost !== undefined) noteClampedToHold(run, a, attempt, built.unclampedCost, built.cost);
    return charge(
      run,
      a,
      attempt,
      built.cost,
      built.sides,
      built.evidence,
      built.payable,
      usage,
      built.rawUsage,
      0n,
      streamReleased,
      logUsage,
      { settleFields: built.settleFields, metaPlatformFeeBps: built.metaPlatformFeeBps },
    );
  }
  const { quoteTier, servedTier } = resolveSettledServiceTier(route.record, run.settlement.pricingFeatures.serviceTier, billingMeta?.reportedTier ?? null, run.facts.privatePoolId !== null);
  run.settlement.servedServiceTier = servedTier;
  let tokens = settlement.tokens;
  let effectiveRawUsage = rawUsage;
  // Charged at the client's cap (OUTPUT_OVERRUN charge_limit): the evidence keeps the usage the upstream reported and
  // states the cap it was billed at (`output_cap`), which the ledger accepts only for exactly that difference.
  const outputCap = "cappedFrom" in settlement ? tokens.output : undefined;
  const pricedAtMs = pricedAtMsOf(run);
  const lcThreshold = quoteLongContextThreshold(route.record.quote, quoteTier, pricedAtMs);
  // B3: an estimated/counted input token count must NEVER trigger the long-context pricing tier.
  const allowLongContext = !estimatedInput;
  const feeBps = run.facts.privatePoolFeeBps ?? run.deps.cfg.platformFeeBps;
  let appliedLongContext = allowLongContext && lcThreshold !== undefined && tokens.input > BigInt(lcThreshold);
  let rawEffQuote = effectiveSupplierQuote(route.record.quote, quoteTier, appliedLongContext, pricedAtMs);
  let effQuote = rawEffQuote === undefined ? undefined : normalizeUnrequestedCacheWrite1h(rawEffQuote, run.facts.asksWrite1h, tokens.cache_write_1h);
  let priced = effQuote === undefined ? undefined : generationPriceOf(effQuote, feeBps, pricedAtMs);
  if (effQuote === undefined || priced === undefined) {
    return usageRefused(run, attempt, "billing_usage_invalid", "upstream_usage_invalid", "effective tier price unavailable for route quote", rawUsage);
  }
  // B3: unreported input is placed in `cache_read` to bill at the cache-read rate; if the route has no
  // cache-read price (`null`) or an unusual quote sets `cacheRead > input`, fall back to base input so
  // unreported input always bills at `min(input, cacheRead)` and usage matches the billed tier.
  if (earlyDisconnectPartial && estimatedInput && tokens.cache_read > 0n && (effQuote.cacheRead === null || effQuote.cacheRead > effQuote.input)) {
    const baseTokens = { ...tokens, cache_read: 0n };
    const rebuiltRaw = buildNativeUsageObject(run.upstreamProtocol, baseTokens);
    if (rebuiltRaw !== null) {
      tokens = baseTokens;
      effectiveRawUsage = rebuiltRaw;
    }
  }
  // A route that prices image or audio tokens apart bills each modality at its own rate (`prices_modalities`).
  // Its counters are read from the raw usage there, so an answer that passed the request's cap (OUTPUT_OVERRUN
  // charge_limit) is not billed at the cap on it: it is refused, as under refuse, and never billed past the cap.
  if (pricesModalities(priced.supplierMedia) && "cappedFrom" in settlement) {
    return finishFailed(run, attempt, { kind: "output_over_limit", reason: `${settlement.cappedFrom} output tokens reported, above the ${tokens.output} the request allowed, on a route that prices image or audio output apart` }, rawUsage);
  }
  if (pricesModalities(priced.supplierMedia)) return settleModalities(run, a, attempt, effectiveRawUsage ?? null, priced.supplierMedia, billingMeta, streamReleased, earlyDisconnectPartial, estimatedInput, estimatedOutput);
  // Money arithmetic is exact on safe integers only (docs/cloudflare-native.md 6.2); the ledger's own
  // range is i64 (inference.rs `checked`: "a usage counter is above the ledger's range").
  // Only bill hosted tools the client actually requested and this route's offer explicitly prices per call,
  // enforcing client `max_uses` (or `DEFAULT_UNBOUNDED_TOOL_USES` when unbounded).
  const boundedTools = boundedHostedToolCalls(run.settlement.pricingFeatures.hostedTools, billingMeta?.toolCalls, route.record.quote);
  if (!boundedTools.ok) {
    if (attempt.evidence !== undefined) attempt.evidence.providerFault = true;
    return usageRefused(run, attempt, "billing_usage_invalid", boundedTools.reason, boundedTools.why, rawUsage);
  }
  const { toolCalls, observedToolCalls, toolMaxUses, activeTools, capped } = boundedTools;
  if (capped.length > 0) noteHostedToolsCapped(run, a, attempt, capped);
  const safe = [tokens.input, tokens.output, tokens.cache_read, tokens.cache_write, tokens.cache_write_1h].every((t) => t <= BigInt(Number.MAX_SAFE_INTEGER));
  if (!safe) return usageRefused(run, attempt, "billing_usage_invalid", "upstream_usage_invalid", `a usage counter is above the safe integer range of ${Number.MAX_SAFE_INTEGER}`, rawUsage);
  let customerToolCharge = 0n;
  let supplierToolPayable = 0n;
  let supplierToolPrices: Readonly<Partial<Record<(typeof HOSTED_TOOL_NAMES)[number], bigint>>> | undefined;
  let customerToolPrices: Readonly<Partial<Record<(typeof HOSTED_TOOL_NAMES)[number], bigint>>> | undefined;
  if (activeTools.length > 0) {
    const tp = toolPricesOf(route.record.quote, feeBps, activeTools);
    if (tp === undefined) {
      return usageRefused(run, attempt, "billing_usage_invalid", "upstream_usage_invalid", `upstream invoked unpriced hosted tool(s): ${activeTools.join(", ")}`, rawUsage);
    }
    const cCharge = toolChargeOf(toolCalls, tp.customer);
    const sPayable = toolChargeOf(toolCalls, tp.supplier);
    if (cCharge === undefined || sPayable === undefined) {
      return usageRefused(run, attempt, "billing_usage_invalid", "upstream_usage_invalid", "invalid hosted tool charge or arithmetic overflow", rawUsage);
    }
    customerToolCharge = cCharge;
    supplierToolPayable = sPayable;
    supplierToolPrices = tp.supplier;
    customerToolPrices = tp.customer;
  }
  if (!estimatedInput) {
    attempt.billedInput = tokens.input;
    checkBilledPrefix(run, route.record.endpointId, tokens.input, inputAllowance(run, route));
  }
  // The charge is the sum of its input side, output side (`usageCostParts`), and any hosted tool surcharges.
  let sides = usageCostParts(tokens, customerTextRates(priced.rate));
  let tokenPayable = usageCost(tokens, quoteTextRates(effQuote));
  // gray-ledger `Error::Amount`'s text, as `charge` refuses it.
  if (sides === undefined || tokenPayable === undefined) return usageRefused(run, attempt, "billing_usage_invalid", "upstream_usage_invalid", "invalid amount or arithmetic overflow", rawUsage);
  let cost = sides.input + sides.output + customerToolCharge;
  let payable = tokenPayable + supplierToolPayable;
  // Server-side partial settlement on early disconnect is bounded safely by the authorized hold:
  // clamp produced token counters and rebuild native rawUsage so ledger evidence matches exactly.
  // A request with a tool the vendor runs is clamped the same way (`clampsToHold`): its input bound is an estimate (the
  // body plus a per-use allowance), so a valid answer past the hold is charged the hold, never released for nothing on
  // the supplier.
  const clampTo = clampsToHold(run, earlyDisconnectPartial, billingMeta);
  // A hold narrowed to its first tier is raised to the cost before anything of it is cut or refused (hold-cover.ts).
  const room = await raiseToSettle(run, cost, clampTo !== null);
  const uncollected = (amount: bigint): void => {
    if (room.kind !== "as_held") noteSettleRaiseFailed(run, route.record.endpointId, amount, room.kind === "later" ? "ambiguous" : room.reason);
  };
  if (clampTo !== null && cost > run.settlement.boundM) {
    const unclamped = cost;
    const clampFailed = (why: string): SettleOutcome => {
      uncollected(unclamped);
      return clampTo === "early_disconnect"
        ? { ok: false, code: "early_disconnect_zero_cost", reason: "client_left_unread", why }
        : usageRefused(run, attempt, "billing_usage_invalid", "usage_exceeds_bound", `the usage costs ${unclamped} micro-USD, more than the ${run.settlement.boundM} micro-USD held for the request, and ${why}`, effectiveRawUsage);
    };
    const tokenBound = run.settlement.boundM > customerToolCharge ? run.settlement.boundM - customerToolCharge : 0n;
    const clamped = clampTokensToBound(tokens, tokenRates(priced.rate), tokenBound);
    const clampedRaw = rebuiltRawUsage(run.upstreamProtocol, clamped, effectiveRawUsage);
    if (clampedRaw === null) return clampFailed("partial produced usage could not be clamped within hold bound");
    tokens = clamped;
    effectiveRawUsage = clampedRaw;
    appliedLongContext = allowLongContext && lcThreshold !== undefined && tokens.input > BigInt(lcThreshold);
    rawEffQuote = effectiveSupplierQuote(route.record.quote, quoteTier, appliedLongContext, pricedAtMs);
    effQuote = rawEffQuote === undefined ? undefined : normalizeUnrequestedCacheWrite1h(rawEffQuote, run.facts.asksWrite1h, tokens.cache_write_1h);
    priced = effQuote === undefined ? undefined : generationPriceOf(effQuote, feeBps, pricedAtMs);
    if (effQuote === undefined || priced === undefined) return clampFailed("effective tier price unavailable after hold clamping");
    sides = usageCostParts(tokens, customerTextRates(priced.rate));
    tokenPayable = usageCost(tokens, quoteTextRates(effQuote));
    if (sides === undefined || tokenPayable === undefined) return clampFailed("invalid amount after hold clamping");
    cost = sides.input + sides.output + customerToolCharge;
    payable = tokenPayable + supplierToolPayable;
    if (clampTo === "server_input") noteClampedToHold(run, a, attempt, unclamped, cost);
    uncollected(unclamped - cost);
  }
  if (safeAmount(cost) === undefined || safeAmount(payable) === undefined) {
    return usageRefused(run, attempt, "billing_usage_invalid", "upstream_usage_invalid", "invalid amount or arithmetic overflow", effectiveRawUsage);
  }
  if (earlyDisconnectPartial && cost === 0n) {
    return { ok: false, code: "early_disconnect_zero_cost", reason: "client_left_unread", why: "partial produced usage priced to 0 micro-USD" };
  }
  const usage = {
    input_tokens: Number(tokens.input),
    output_tokens: Number(tokens.output),
    cache_read_input_tokens: Number(tokens.cache_read),
    cache_write_input_tokens: Number(tokens.cache_write),
    cache_write_1h_input_tokens: Number(tokens.cache_write_1h),
  };
  // Nit 3: keep `cache_read_input_tokens` on ledger `usage`/evidence (where unreported input is priced at
  // the cache-read rate), but NEVER record Gray's synthetic estimated input as supplier-reported
  // `cache_read_tokens` in the request log; tag `attempt.usageNote` explicitly when tokens are estimated.
  const logUsage = earlyDisconnectPartial && estimatedInput ? { ...usage, cache_read_input_tokens: 0 } : usage;
  const estimatedNote = partialUsageNote(earlyDisconnectPartial, estimatedInput, estimatedOutput);
  // A model check held nothing, so no bound applies, and its answer needs no ledger evidence: it is delivered here.
  if (run.caller.modelCheck) return checkAnswered(run, a, attempt, logUsage, effectiveRawUsage);
  const later = room.kind === "later" ? room : null;
  if (cost > run.settlement.boundM) uncollected(cost);
  if (cost > run.settlement.boundM && later === null) {
    return usageRefused(run, attempt, "billing_usage_invalid", "usage_exceeds_bound", `the usage costs ${cost} micro-USD, more than the ${run.settlement.boundM} micro-USD held for the request`, effectiveRawUsage);
  }
  const protocol = run.upstreamProtocol;
  const evidenceRawUsage = activeTools.length > 0 && effectiveRawUsage !== null ? attachHostedToolCallsToRawUsage(protocol, effectiveRawUsage, observedToolCalls) : effectiveRawUsage;
  const evidence = await evidenceFor(
    {
      model: a.model,
      protocol,
      clientProtocol: run.facts.translation === null ? null : run.protocol,
      route,
      platformFeeBps: feeBps,
      ...(run.facts.privatePoolId !== null ? { privatePoolId: run.facts.privatePoolId } : {}),
      ceiling: run.settlement.ceiling,
      tokens,
      rawUsage: evidenceRawUsage,
      quoteOverride: effQuote,
      rateOverride: priced.rate,
      ...(servedTier !== null ? { serviceTier: servedTier } : {}),
      ...(appliedLongContext ? { longContext: true } : {}),
      ...(activeTools.length > 0 ? { toolCalls, supplierToolPrices, customerToolPrices } : {}),
      ...(capped.length > 0 ? { toolCallMaxUses: toolMaxUses } : {}),
      ...(outputCap === undefined ? {} : { outputCap }),
    },
    cost,
  );
  if (!evidence.ok) {
    emitStructuredLog(run.lane === null ? { level: "alert", event: "usage_evidence_invalid", request_id: run.requestId, endpoint: route.record.endpointId, why: evidence.why } : laneSafeLog({ level: "alert", event: "usage_evidence_invalid", request_id: run.requestId, endpoint: route.record.endpointId }), { stream: "error" });
    return { ok: false, code: "billing_usage_invalid", reason: "usage_evidence_invalid", why: evidence.why };
  }
  if (estimatedNote !== null && attempt.usageNote == null) attempt.usageNote = estimatedNote;
  return charge(run, a, attempt, cost, sides, evidence.text, evidence.payable === null ? payable : evidence.payable, usage, effectiveRawUsage, customerToolCharge, streamReleased, logUsage, undefined, later);
}

/** Explicit request-log `usage_note` marking estimated partial-disconnect tokens distinctly (Nit 3). */
function partialUsageNote(earlyDisconnectPartial: boolean, estimatedInput: boolean, estimatedOutput: boolean): string | null {
  if (!earlyDisconnectPartial) return null;
  if (estimatedInput && estimatedOutput) return "partial_estimated_input_output";
  if (estimatedInput) return "partial_estimated_input";
  if (estimatedOutput) return "partial_estimated_output";
  return null;
}

/**
 * A model check's answer whose usage was checked as a customer's is (missing, invalid, past the request's output
 * limit, past the ledger's range: each as `settle` and `settleModalities` refuse or deliver it), delivered without a
 * charge (`checkDelivered`): its usage, output tokens and reasoning in the record, its relay account (S27), and the
 * traffic evidence of what it exercised, as `charge` notes them for a customer's.
 */
export function checkAnswered(run: SettleRun, a: Answering, attempt: Attempt, usage: Record<string, number>, rawUsage: Json | null): SettleOutcome {
  answeredUsage(run, a, attempt, usage, rawUsage);
  checkDelivered(run);
  answeredBy(run, a, attempt, usage, rawUsage);
  return { ok: true };
}

/**
 * What an answer's usage tells the record (`charge`, `checkAnswered`): the usage, the attempt's output tokens, the
 * reasoning tokens; and the estimation's two inputs (r24, `estInput`): the uncached input, the input less its cache
 * reads (its cache writes are in it, @gray/protocol counters.ts), and the cache reads. None for an answer that did not
 * output text alone (`textOnly`), which is no text decode: image or audio output counted or carried, its usage's
 * output details unreadable, or, where its usage does not say, a model whose facts list other output. And what its
 * throughput reads (`throughputTokens`): `textOnly` and the reasoning its usage reports (`gateReasoning`).
 */
export function answeredUsage(run: SettleRun, a: Answering, attempt: Attempt, usage: Record<string, number>, rawUsage: Json | null): void {
  run.settlement.usage = usage;
  const input = usage.input_tokens ?? 0;
  const output = usage.output_tokens ?? 0;
  attempt.outputTokens = output;
  const total = input + output;
  if (Number.isSafeInteger(total) && total > 0) attempt.totalTokens = total;
  const cacheRead = usage.cache_read_input_tokens ?? 0;
  const m = outputModalities(run.upstreamProtocol, rawUsage);
  attempt.textOnly =
    (usage.image_output_tokens ?? 0) === 0 &&
    (usage.audio_output_tokens ?? 0) === 0 &&
    attempt.answeredImage !== true &&
    attempt.answeredMedia !== true &&
    m.kind !== "malformed" &&
    (m.kind === "reported" ? m.image === 0n && m.audio === 0n : !a.nonTextOutput);
  attempt.gateReasoning = gateReasoningTokens(run.upstreamProtocol, rawUsage);
  if ((attempt.gateReasoning ?? 0n) > 0n) run.facts.responseReasoning = true;
  if (attempt.textOnly && attempt.multiCandidate !== true && Number.isSafeInteger(input) && Number.isSafeInteger(cacheRead) && cacheRead >= 0 && input >= cacheRead) attempt.estInput = [input - cacheRead, cacheRead];
  const reasoning = reasoningTokens(run.upstreamProtocol, rawUsage);
  if (reasoning !== undefined && reasoning <= BigInt(Number.MAX_SAFE_INTEGER)) run.facts.reasoningTokens = Number(reasoning);
}

/**
 * What a delivered answer with its usage tells beside the money (`charge`, `checkAnswered`): the stack account whose
 * answer it was (S27, S32), and the traffic evidence of what it exercised. A 1-hour write the request did not ask
 * for, on a route that bills the lifetime asked for, fails its mapping's traffic check (`checked`).
 */
export function answeredBy(run: SettleRun, a: Answering, attempt: Attempt, usage: Record<string, number>, rawUsage: Json | null): void {
  run.stackPeer.stackAnswerer = attempt.peer !== undefined ? { accountId: attempt.peer.accountId, endpointId: attempt.route.record.endpointId } : null;
  // S1: preserve `traffic.answered` audit evidence on partial settlements as well as full answers.
  if (run.facts.privatePoolId === null && run.traffic !== null && attempt.evidence !== undefined) {
    if ((usage.cache_write_1h_input_tokens ?? 0) > 0 && !run.facts.asksWrite1h && attempt.route.record.cacheTtlAsRequested) attempt.evidence.flagged = true;
    run.traffic.answered(attempt.evidence, a.contract.request, rawUsage, run.deps.clock());
  }
}

/**
 * Charges an answer whose usage was checked: `cost` at the attempt's frozen rates with the ledger's
 * `evidence` and the supplier's `payable`, to the account shard, which answers once its batch is on disk;
 * only then may the terminal frame go (docs/cloudflare-native.md 5.1 rule 7). `sides` are the input side and
 * the output side `cost` is the sum of, which the request's record keeps (docs/effective-prices.md); they
 * are no part of what the shard is sent.
 */
export async function charge(
  run: SettleRun,
  a: Answering,
  attempt: Attempt,
  cost: bigint,
  sides: TokenSides | null,
  evidence: string,
  payable: bigint,
  usage: Record<string, number>,
  rawUsage: Json | null,
  extraMicrousd = 0n,
  streamReleased = false,
  logUsage: Record<string, number> = usage,
  privateOpts?: { readonly settleFields: Readonly<Record<string, unknown>>; readonly metaPlatformFeeBps: number | null },
  // The hold's raise to `cost` was not answered (hold-cover.ts `raiseToSettle`): charged later, raised first.
  later: { readonly overloaded: boolean } | null = null,
): Promise<SettleOutcome> {
  // A model check is delivered before it gets here (`checkAnswered`); one that did is Gray's failure, never a charge.
  if (run.caller.modelCheck) throw new Error("a model check is never charged");
  const route = attempt.route;
  const protocol = run.upstreamProtocol;
  answeredUsage(run, a, attempt, logUsage, rawUsage);
  const unsplitNote = cacheWriteUnsplitNote(protocol, rawUsage, run.requestId, route.record.endpointId, route.record.model);
  if (unsplitNote !== null) emitStructuredLog(run.lane === null ? unsplitNote : laneSafeLog(unsplitNote));
  // The account shard writes the charge in its next batch and answers once it is on disk; only then
  // may the terminal frame go (docs/cloudflare-native.md 5.1 rule 7).
  run.settlement.holdDecided = true;
  const accountKey = run.caller.accountKey!;
  const input: SettleInput = {
    token: run.settlement.token!,
    amount: Number(cost),
    evidenceHash: evidenceHash(evidence),
    provider: route.record.operator,
    payable: Number(payable),
    accrualId: accrualId(accountKey),
    usage,
    // TODO: the gateway's admission signature (docs/cloudflare-native.md 5.1 rule 11): the shard does not verify one yet.
    admissionSignature: null,
    ...(privateOpts?.settleFields ?? {}),
    // The projection's columns (docs/cloudflare-native/jobs.md 2.2 and 7).
    meta: {
      request_id: run.caller.requestKey,
      kind: "completion",
      evidence,
      workspace: run.caller.key!.workspaceId,
      public_request_id: run.requestId,
      model: a.model,
      protocol,
      // The client application (the ledger's `client`, `client_version`; inference.rs `Admit`). A
      // lane settlement carries neither (design v2 §D, M13): the shard's projection is Gray's, and
      // the lane's promise is that no client identity reaches it.
      ...(run.lane === null ? { client: run.client.client, client_version: run.client.clientVersion } : {}),
      // Held below its bound only in debt mode (the admit's expectedCost, admission.ts): the jobs count such a hold's
      // discount in flight and the requests a rollback waits for by it (jobs/src/ledger/debt.ts INFLIGHT_DISCOUNT).
      hold_mode: holdMode(run.settlement.heldMicrousd, run.settlement.boundMicrousd),
      endpoint: route.record.endpointId,
      attempt: attempt.index,
      offer_id: route.record.quote.offerId,
      offer_version: route.record.quote.version,
      platform_fee_bps: privateOpts !== undefined ? privateOpts.metaPlatformFeeBps : (run.facts.privatePoolFeeBps ?? run.deps.cfg.platformFeeBps),
      output_cap: run.facts.outputCap,
      output_cap_source: run.facts.outputCapSource === null ? null : run.facts.outputCapSource === "client" ? "client" : "gray",
        ...clientKeyRecord(run),
      ...listedRecord(run),
      // The stack account whose answer this charges (S61): the accrual keeps it, so the relay's income splits by account.
      ...(attempt.peer?.accountId ? { relay_account_id: attempt.peer.accountId } : {}),
    },
  };
  const session = run.facts.privatePricingSession;
  // Within what the post phase leaves (B_post, docs/request-path-availability.md M1): past it an unreleased answer is
  // withheld and any late charge refunded (`withhold`, M8); a stream whose tokens already reached the client retries
  // settlement in `waitUntil` without releasing the hold for $0 (`settleDeliveredLater`).
  const settled: Awaited<ReturnType<typeof settleWithRetry>> = later !== null
    ? { ok: false, code: "unavailable", message: "the account shard did not answer the raise of the hold", ...(later.overloaded ? { overloaded: true as const } : {}) }
    : await settleWithRetry(run.io.accounts, input, settleTiming(run));
  const billingUnavailable = !settled.ok && settled.code === "unavailable";
  if (billingUnavailable) {
    const overloaded = settled.overloaded === true;
    if (chargeUnavailableMode(streamReleased) === "background_settle") {
      session?.markBackgroundSettlePending("delivered_stream");
      settleDeliveredLater(run, a, attempt, input, sides, logUsage, rawUsage, extraMicrousd, overloaded, cost, payable, later !== null);
      return { ok: false, code: "billing_finalize_delayed", reason: "billing_finalize_delayed:unavailable", why: settled.message, blameless: true, billingUnavailable: true };
    }
    session?.markBackgroundSettlePending("withheld");
    withhold(run, input, attempt.index, overloaded, cost, payable);
  }
  if (!settled.ok) {
    if (!billingUnavailable) {
      session?.onShardSettleRefused?.({
        requestId: run.requestId,
        cost,
        payable,
        shardResult: settled,
        runOutbound: (call, countAsWait) => run.outbound.run(call, countAsWait),
        waitUntil: (work) => run.ctx.waitUntil(work),
      });
    }
    // A refusal: the shard took no charge, and the hold is released with the reason. A withheld answer's
    // hold is resolved after the answer, so the release below changes nothing.
    if (!run.settlement.finalizeInDoubt) run.settlement.holdDecided = false;
    return { ok: false, code: "billing_finalize_failed", reason: `billing_finalize_failed:${settled.code}`, why: settled.message, ...(billingUnavailable ? { billingUnavailable: true } : {}) };
  }
  recordChargedOutcome(run, a, attempt, settled.amount, settled.chargeSeq, sides, logUsage, rawUsage, extraMicrousd);
  session?.onShardSettled({
    requestId: run.requestId,
    cost,
    payable,
    runOutbound: (call, countAsWait) => run.outbound.run(call, countAsWait),
    waitUntil: (work) => run.ctx.waitUntil(work),
  });
  return { ok: true };
}

/** Records a confirmed shard charge onto `run.settlement` and notes route evidence. */
function recordChargedOutcome(
  run: SettleRun,
  a: Answering,
  attempt: Attempt,
  amount: number,
  chargeSeq: number | null,
  sides: TokenSides | null,
  usage: Record<string, number>,
  rawUsage: Json | null,
  extraMicrousd: bigint,
): void {
  const route = attempt.route;
  // A settled charge is `charged`, at 0 too (wide_event/request.rs: `charged_microusd` set); `free` is an
  // answer delivered without usage (`settleUncharged`).
  run.settlement.billing = "charged";
  run.settlement.charged = amount;
  // A generation charge is billed by tokens (no unit): sides that are missing or are not the settled charge are not
  // kept, and alert, and the charge stands as the shard settled it. The line holds ids and amounts only, so a lane
  // says it too (`laneSafeLog`).
  const kept = recordedSides(sides, amount, null, extraMicrousd);
  if (kept.mismatch) {
    const line = chargeSidesMismatch(run.requestId, route.record.endpointId, sides, amount);
    emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "error" });
  }
  run.settlement.chargedSides = kept.sides;
  run.settlement.chargeSeq = chargeSeq;
  if (attempt.billedInput !== undefined) recordBilledPrefix(run, route.record.endpointId, attempt.billedInput);
  // A billed answer is evidence of what it exercised (`answered`), and names its stack account.
  answeredBy(run, a, attempt, usage, rawUsage);
}

/**
 * Settles an answer of a route that prices image or audio tokens apart from text (inference.rs `check_usage`
 * with `usage_counters`, `checked`, `settle`): the usage's counters with their image and audio subsets
 * (image-usage.ts `usageCounters`), each at the route's rate, charged within the request's bound (`priced`), the
 * supplier's media prices frozen into the evidence. A Gemini answer that carried a generated image its
 * usage did not count apart, on a route that prices image output tokens, is billed by IMAGE_USAGE_UNSPLIT
 * (`bill_unsplit_image`): at the image price, the attempt's request log noting `image_usage_unsplit` once
 * it is charged (`charged_usage_note`), or delivered free (`finishFailed`); either way with the alert
 * `image_usage_unsplit`. An answer whose usage is then refused (past the ledger's range, above the bound)
 * neither alerts nor counts.
 */
export async function settleModalities(run: SettleRun, a: Answering, attempt: Attempt, rawUsage: Json | null, supplierMedia: HoldMediaRates, billingMeta?: ResponseBillingMeta, streamReleased = false, earlyDisconnectPartial = false, estimatedInput = false, estimatedOutput = false): Promise<SettleOutcome> {
  const route = attempt.route;
  const protocol = run.upstreamProtocol;
  let raw = rawUsage ?? null;
  const policy = run.deps.cfg.imageUsageUnsplit;
  // Nit 4: synthetic early-disconnect usage carries flat text counters without `candidatesTokensDetails`;
  // never treat it as a supplier `image_usage_unsplit` violation or raise a false supplier alert.
  let read = countersOfUsage(protocol, raw, route.rate.media, attempt.answeredImage === true && !earlyDisconnectPartial, policy);
  if (!read.ok) return finishFailed(run, attempt, read.error, rawUsage);
  let counters = read.counters;
  const { quoteTier, servedTier } = resolveSettledServiceTier(route.record, run.settlement.pricingFeatures.serviceTier, billingMeta?.reportedTier ?? null, run.facts.privatePoolId !== null);
  run.settlement.servedServiceTier = servedTier;
  const pricedAtMs = pricedAtMsOf(run);
  const lcThreshold = quoteLongContextThreshold(route.record.quote, quoteTier, pricedAtMs);
  // B3: an estimated/counted input token count must NEVER trigger the long-context pricing tier.
  const allowLongContext = !estimatedInput;
  const feeBps = run.facts.privatePoolFeeBps ?? run.deps.cfg.platformFeeBps;
  let appliedLongContext = allowLongContext && lcThreshold !== undefined && counters.input_tokens > BigInt(lcThreshold);
  let rawEffQuote = effectiveSupplierQuote(route.record.quote, quoteTier, appliedLongContext, pricedAtMs);
  let effQuote = rawEffQuote === undefined ? undefined : normalizeUnrequestedCacheWrite1h(rawEffQuote, run.facts.asksWrite1h, counters.cache_write_1h_input_tokens);
  let effPriced = effQuote === undefined ? undefined : generationPriceOf(effQuote, feeBps, pricedAtMs);
  if (effQuote === undefined || effPriced === undefined) {
    return usageRefused(run, attempt, "billing_usage_invalid", "upstream_usage_invalid", "effective tier price unavailable for route quote", rawUsage);
  }
  const boundedTools = boundedHostedToolCalls(run.settlement.pricingFeatures.hostedTools, billingMeta?.toolCalls, route.record.quote);
  if (!boundedTools.ok) {
    if (attempt.evidence !== undefined) attempt.evidence.providerFault = true;
    return usageRefused(run, attempt, "billing_usage_invalid", boundedTools.reason, boundedTools.why, rawUsage);
  }
  const { toolCalls, observedToolCalls, toolMaxUses, activeTools, capped } = boundedTools;
  if (capped.length > 0) noteHostedToolsCapped(run, a, attempt, capped);
  let customerToolCharge = 0n;
  let supplierToolPrices: Readonly<Partial<Record<(typeof HOSTED_TOOL_NAMES)[number], bigint>>> | undefined;
  let customerToolPrices: Readonly<Partial<Record<(typeof HOSTED_TOOL_NAMES)[number], bigint>>> | undefined;
  if (activeTools.length > 0) {
    const tp = toolPricesOf(route.record.quote, feeBps, activeTools);
    if (tp === undefined) {
      return usageRefused(run, attempt, "billing_usage_invalid", "upstream_usage_invalid", `upstream invoked unpriced hosted tool(s): ${activeTools.join(", ")}`, rawUsage);
    }
    const cCharge = toolChargeOf(toolCalls, tp.customer);
    if (cCharge === undefined) {
      return usageRefused(run, attempt, "billing_usage_invalid", "upstream_usage_invalid", "invalid hosted tool charge or arithmetic overflow", rawUsage);
    }
    customerToolCharge = cCharge;
    supplierToolPrices = tp.supplier;
    customerToolPrices = tp.customer;
  }
  // A model check held nothing: only the ledger's own range bounds what its usage may cost.
  let maxBound = run.caller.modelCheck ? LEDGER_MAX : run.settlement.boundM;
  let amount = priced(counters, tokenRates(effPriced.rate), maxBound);
  const clampTo = clampsToHold(run, earlyDisconnectPartial, billingMeta);
  const over = (): boolean => (!amount.ok && amount.overBound) || (amount.ok && amount.amount + customerToolCharge > maxBound);
  let room: SettleRoom = { kind: "as_held" };
  let unclamped: bigint | null = null;
  if (over()) {
    // What the usage costs, priced once within the ledger's range: what a narrowed hold is raised to before anything of it
    // is cut or refused (hold-cover.ts), and the warning's uncharged amount.
    const whole = priced(counters, tokenRates(effPriced.rate), LEDGER_MAX);
    unclamped = whole.ok ? whole.amount + customerToolCharge : null;
    if (unclamped !== null) {
      room = await raiseToSettle(run, unclamped, clampTo !== null);
      maxBound = room.kind === "later" ? unclamped : run.settlement.boundM;
      amount = priced(counters, tokenRates(effPriced.rate), maxBound);
    }
  }
  const uncollected = (left: bigint | null): void => {
    if (room.kind !== "as_held") noteSettleRaiseFailed(run, route.record.endpointId, left ?? 0n, room.kind === "later" ? "ambiguous" : room.reason);
  };
  if (clampTo !== null && over()) {
    const clampFailed = (why: string): SettleOutcome => {
      uncollected(unclamped);
      return clampTo === "early_disconnect"
        ? { ok: false, code: "early_disconnect_zero_cost", reason: "client_left_unread", why }
        : usageRefused(run, attempt, "billing_usage_invalid", "usage_exceeds_bound", `the usage costs more than the ${maxBound} micro-USD held for the request, and ${why}`, raw);
    };
    const tokenBound = maxBound > customerToolCharge ? maxBound - customerToolCharge : 0n;
    const clamped = clampTokensToBound(
      {
        input: counters.input_tokens,
        output: counters.output_tokens,
        cache_read: counters.cache_read_input_tokens,
        cache_write: counters.cache_write_input_tokens,
        cache_write_1h: counters.cache_write_1h_input_tokens,
      },
      tokenRates(effPriced.rate),
      tokenBound,
    );
    const clampedRaw = rebuiltRawUsage(protocol, clamped, raw);
    if (clampedRaw === null) return clampFailed("partial produced usage could not be clamped within hold bound");
    raw = clampedRaw;
    read = countersOfUsage(protocol, raw, route.rate.media, false, policy);
    if (!read.ok) return clampFailed("clamped partial usage could not be read");
    counters = read.counters;
    appliedLongContext = allowLongContext && lcThreshold !== undefined && counters.input_tokens > BigInt(lcThreshold);
    rawEffQuote = effectiveSupplierQuote(route.record.quote, quoteTier, appliedLongContext, pricedAtMs);
    effQuote = rawEffQuote === undefined ? undefined : normalizeUnrequestedCacheWrite1h(rawEffQuote, run.facts.asksWrite1h, counters.cache_write_1h_input_tokens);
    effPriced = effQuote === undefined ? undefined : generationPriceOf(effQuote, feeBps, pricedAtMs);
    if (effQuote === undefined || effPriced === undefined) return clampFailed("effective tier price unavailable after hold clamping");
    amount = priced(counters, tokenRates(effPriced.rate), maxBound);
    if (clampTo === "server_input" && amount.ok) noteClampedToHold(run, a, attempt, unclamped, amount.amount + customerToolCharge);
    if (amount.ok) uncollected(unclamped === null ? null : unclamped - amount.amount - customerToolCharge);
  } else if (over() || room.kind === "later") uncollected(unclamped);
  if (!amount.ok) return usageRefused(run, attempt, "billing_usage_invalid", amount.overBound ? "usage_exceeds_bound" : "upstream_usage_invalid", amount.error.reason, raw);
  const cost = amount.amount + customerToolCharge;
  if (earlyDisconnectPartial && cost === 0n) {
    return { ok: false, code: "early_disconnect_zero_cost", reason: "client_left_unread", why: "partial produced usage priced to 0 micro-USD" };
  }
  if (cost > maxBound) {
    return usageRefused(run, attempt, "billing_usage_invalid", "usage_exceeds_bound", `the usage costs ${cost} micro-USD, more than the ${maxBound} micro-USD held for the request`, raw);
  }
  const note = chargedUsageNote(read.imageUnsplit);
  if (note !== null) {
    alertImageUnsplit(run, attempt, raw, policy);
    attempt.usageNote = note;
  } else {
    const estimatedNote = partialUsageNote(earlyDisconnectPartial, estimatedInput, estimatedOutput);
    if (estimatedNote !== null && attempt.usageNote == null) attempt.usageNote = estimatedNote;
  }
  const safe = (n: bigint) => (n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : Number.MAX_SAFE_INTEGER);
  const usage = {
    input_tokens: safe(counters.input_tokens),
    output_tokens: safe(counters.output_tokens),
    cache_read_input_tokens: safe(counters.cache_read_input_tokens),
    cache_write_input_tokens: safe(counters.cache_write_input_tokens),
    cache_write_1h_input_tokens: safe(counters.cache_write_1h_input_tokens),
    image_input_tokens: safe(counters.image_input_tokens),
    audio_input_tokens: safe(counters.audio_input_tokens),
    image_output_tokens: safe(counters.image_output_tokens),
    audio_output_tokens: safe(counters.audio_output_tokens),
  };
  const logUsage = earlyDisconnectPartial && estimatedInput ? { ...usage, cache_read_input_tokens: 0 } : usage;
  if (run.caller.modelCheck) return checkAnswered(run, a, attempt, logUsage, raw);
  const evidenceRawUsage = activeTools.length > 0 && raw !== null ? attachHostedToolCallsToRawUsage(protocol, raw, observedToolCalls) : raw;
  const evidenceUsage = activeTools.length > 0 ? { ...counters, tool_calls: toolCalls } : counters;
  const evidence = await generationMediaEvidence({
    model: a.model,
    protocol,
    clientProtocol: run.facts.translation === null ? null : run.protocol,
    route,
    supplierMedia,
    platformFeeBps: feeBps,
    ...(run.facts.privatePoolId !== null ? { privatePoolId: run.facts.privatePoolId } : {}),
    ceiling: run.settlement.ceiling,
    usage: evidenceUsage,
    rawUsage: evidenceRawUsage,
    quoteOverride: effQuote,
    rateOverride: effPriced.rate,
    ...(servedTier !== null ? { serviceTier: servedTier } : {}),
    ...(appliedLongContext ? { longContext: true } : {}),
    ...(activeTools.length > 0 ? { supplierToolPrices, customerToolPrices } : {}),
    ...(capped.length > 0 ? { toolCallMaxUses: toolMaxUses } : {}),
  });
  const verdict = judgeEvidence(evidence, cost);
  if (!verdict.ok) {
    const line = { level: "alert", event: "usage_evidence_invalid", request_id: run.requestId, endpoint: route.record.endpointId, why: verdict.why };
    emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "error" });
    return { ok: false, code: "billing_usage_invalid", reason: "usage_evidence_invalid", why: verdict.why };
  }
  // A generation route bills by tokens (`generationPriceOf` leaves a unit price out): its charge has the two sides.
  return charge(run, a, attempt, cost, tokenSides(amount.parts, null), verdict.text, verdict.payable ?? 0n, usage, raw, customerToolCharge, streamReleased, logUsage, undefined, room.kind === "later" ? room : null);
}

/**
 * Records observability telemetry and response header metadata when an unbounded hosted tool
 * exceeded `DEFAULT_UNBOUNDED_TOOL_USES` and was billed at the hold ceiling (D-01).
 */
/**
 * A native usage object rebuilt from `tokens` (`buildNativeUsageObject`: an estimate's or a clamp's counters), keeping
 * the hosted tool counts the vendor reported. An Anthropic answer reports them in its usage (`server_tool_use`), where
 * the ledger reads them back (@gray/ledger-keys evidence), so a rebuilt object without them is refused.
 */
function rebuiltRawUsage(protocol: Protocol, tokens: Parameters<typeof buildNativeUsageObject>[1], original: Json | null | undefined): Json | null {
  const rebuilt = buildNativeUsageObject(protocol, tokens);
  if (rebuilt === null || protocol !== "anthropic_messages" || original == null || !isObject(original) || !isObject(rebuilt)) return rebuilt;
  const tools = get(original, "server_tool_use");
  return tools === undefined || tools === null ? rebuilt : { ...rebuilt, server_tool_use: tools };
}

/**
 * Whether a usage past the hold is charged the hold instead of refused: an early disconnect's partial usage, or a
 * request with a tool the vendor runs (`RequestedPricingFeatures.serverToolUses`) whose answer shows such a tool ran
 * (`ResponseBillingMeta.vendorToolRan`), since its input bound (the body and a per-use allowance) is an estimate. Null for
 * every other request, an answer whose tools did not run among them, whose usage past the hold stays
 * `usage_exceeds_bound`, and for a model check.
 */
export function clampsToHold(run: SettleRun, earlyDisconnectPartial: boolean, billingMeta: ResponseBillingMeta | undefined): "early_disconnect" | "server_input" | null {
  if (run.caller.modelCheck) return null;
  if (earlyDisconnectPartial) return "early_disconnect";
  return run.settlement.pricingFeatures.serverToolUses > 0 && billingMeta?.vendorToolRan === true ? "server_input" : null;
}

/**
 * A warning that a vendor-run tool's answer cost more than its hold and was charged at most the hold (`clampsToHold`):
 * the request id, the endpoint (opaque; it names the model's route), the model where the log is the gateway's, the
 * micro-USD charged and the micro-USD left uncharged (the usage's full price less the charge). An entry's log keeps the
 * opaque and numeric fields (lane/hooks.ts `LANE_LOG_ALLOWED`). A week of these lines, counted and summed per endpoint,
 * resizes the per-use allowance and decides whether a ledger change is worth its own PR. What was left uncharged also
 * counts in the workspace's day (tool-gaps.ts).
 */
function noteClampedToHold(run: SettleRun, a: Answering, attempt: Attempt, unclamped: bigint | null, charged: bigint): void {
  const safe = (n: bigint) => (n <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(n) : Number.MAX_SAFE_INTEGER);
  const line = {
    level: "warn",
    event: "usage_clamped_to_hold",
    request_id: run.requestId,
    endpoint: attempt.route.record.endpointId,
    model: a.model,
    charged_microusd: safe(charged),
    ...(unclamped !== null && unclamped > charged ? { clamped_microusd: safe(unclamped - charged) } : {}),
  };
  emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "warn" });
  if (unclamped !== null && unclamped > charged) (run.deps.serverToolGaps ?? isolateServerToolGaps()).add(run.caller.key!.workspaceId, unclamped - charged, run.deps.clock());
}

function noteHostedToolsCapped(run: SettleRun, a: Answering, attempt: Attempt, capped: readonly CappedHostedTool[]): void {
  run.settlement.hostedToolBillingCap = hostedToolBillingCapHeader(capped);
  const line = {
    level: "warn",
    event: "hosted_tool_billing_capped",
    request_id: run.requestId,
    endpoint: attempt.route.record.endpointId,
    model: a.model,
    protocol: run.upstreamProtocol,
    capped: capped.map((c) => ({ tool: c.tool, observed: Number(c.observed), billed: Number(c.billed) })),
  };
  emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "warn" });
  for (const c of capped) {
    run.admitting.retryEvents.push({ kind: "hosted_tool_billing_capped", tool: c.tool, excess: Number(c.observed - c.billed) });
  }
}

/**
 * Says that an answer's image was not counted apart by its usage (`alert_image_unsplit`, a live warning on
 * the server): an alert line naming the request, the endpoint, the model, the visible output count and the
 * policy, which the alerts router tells the team (workers/alerts `image_usage_unsplit`, notify), grouped by
 * endpoint, and the counter point (gray_image_usage_unsplit_total{policy}). What operations act on:
 * re-register the model per image.
 */
export function alertImageUnsplit(run: SettleRun, attempt: Attempt, raw: Json | null, policy: ImageUsageUnsplit): void {
  // Losslessly: a count past 2^53 is logged as the upstream sent it (`image_unsplit_alert`).
  // On the confidential entry (`public_logs`), strip untrusted upstream fields via `laneSafeLog`.
  const line = imageUnsplitAlert(run.requestId, attempt.route.record.endpointId, attempt.route.record.model, raw, policy);
  emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "error" });
  run.admitting.retryEvents.push({ kind: "image_usage_unsplit", policy });
}

/**
 * A settlement the shard did not confirm within its budget (B_post: ACCOUNT_ADMIT_BUDGET_MS, all its tries) may still
 * commit later: its batch written after the budget ran out, its answer lost, or the call still queued at a stalled
 * shard. The answer is withheld at once (503 billing_finalize_failed, docs/request-path-availability.md M8) and the
 * request recorded unsettled; its hold is resolved after the client is answered, in the request's `waitUntil`
 * (withheld.ts `resolveWithheld`): released (nothing charged), or found closed by a late charge, which gray-jobs refunds
 * because the request's record says its answer was withheld (docs/cloudflare-native/jobs.md 2.5). Only when neither the
 * release nor the settlement answers is the hold left to the shard, with the `settle_in_doubt` alert: it expires an
 * uncharged hold by itself, and a charge that lands for it is refunded the same way.
 */
export function withhold(run: SettleRun, input: SettleInput, attempt: number, overloaded = false, cost = 0n, payable = 0n): void {
  run.settlement.finalizeInDoubt = true;
  run.settlement.billing = "unsettled";
  const release = { reason: "billing_finalize_failed:unavailable", detail: releaseDetail(run, { code: "billing_finalize_failed", attempt }) };
  const base = timing(run);
  // On `overloaded`, wait one jittered backoff (2-4 s) before a delayed background resolution bounded to one 5 s
  // `retrySame` window (`overloadedBackgroundTiming`, worst-case <= 10 s) so an overloaded shard is never piled onto
  // immediately while withheld holds are still freed promptly once overload clears.
  const work = overloaded
    ? waitOverloadedDelay(base).then(() => resolveWithheld(run.io.accounts, input, release, overloadedBackgroundTiming(base)))
    : resolveWithheld(run.io.accounts, input, release, withheldTiming(base));
  run.settlement.withheld = work.then((end) => withheldEnded(run, end, input.token.shard, cost, payable));
  run.ctx.waitUntil(run.settlement.withheld);
}

/**
 * Background settlement retry for a stream whose tokens were already released to the client (`streamReleased === true`):
 * unlike `withhold()`, never calls `resolveWithheld()` to release the hold for $0 or mark for refund; instead retries
 * `settleWithRetry` under `withheldTiming` (15 s) in `waitUntil`, recording the charge if it commits and logging an
 * explicit `delivered_stream_settle_failed` alert if all retries fail. When the foreground settle hit an overloaded
 * shard (`overloaded === true`), sleeps one jittered backoff (2-4 s) before running a delayed background settle
 * bounded to one 5 s `retrySame` window (`overloadedBackgroundTiming`, worst-case <= 10 s) so delivered tokens are
 * billed once overload clears instead of expiring unbilled.
 */
export function settleDeliveredLater(
  run: SettleRun,
  a: Answering,
  attempt: Attempt,
  input: SettleInput,
  sides: TokenSides | null,
  usage: Record<string, number>,
  rawUsage: Json | null,
  extraMicrousd = 0n,
  overloaded = false,
  cost = 0n,
  payable = 0n,
  raiseFirst = false,
): void {
  run.settlement.finalizeInDoubt = true;
  run.settlement.billing = "unsettled";
  const base = timing(run);
  const raising = raiseFirst ? laterSettlement(run, run.io.accounts) : null;
  const shards = raising?.locate ?? run.io.accounts;
  const work = overloaded
    ? waitOverloadedDelay(base).then(() => settleWithRetry(shards, input, overloadedBackgroundTiming(base)))
    : settleWithRetry(shards, input, withheldTiming(base));
  run.settlement.withheld = work
    .then((again) => {
      if (again.ok) {
        recordChargedOutcome(run, a, attempt, again.amount, again.chargeSeq, sides, usage, rawUsage, extraMicrousd);
        if (raiseFirst) noteSettleRaiseRecovered(run, attempt.route.record.endpointId, again.amount);
        run.facts.privatePricingSession?.onShardSettled({
          requestId: run.requestId,
          cost,
          payable,
          runOutbound: (call, countAsWait) => run.outbound.run(call, countAsWait),
          waitUntil: (w) => run.ctx.waitUntil(w),
        });
        return;
      }
      if (raising !== null && again.code !== "unavailable" && !raising.sent()) {
        // The shard said no, and no charge was ever sent: nothing will be charged, so the hold goes back now, not when it expires, as a settlement
        // refused before the answer ended gives it back. `settle_raise_failed` said what was not collected.
        run.settlement.holdDecided = false;
        releaseHold(run, { reason: "usage_exceeds_bound", detail: { code: "billing_usage_invalid", endpoint: attempt.route.record.endpointId, provider: attempt.route.record.operator, attempt: attempt.index } });
        return;
      }
      if (again.code !== "unavailable") {
        run.facts.privatePricingSession?.onShardSettleRefused?.({
          requestId: run.requestId,
          cost,
          payable,
          shardResult: again,
          runOutbound: (call, countAsWait) => run.outbound.run(call, countAsWait),
          waitUntil: (w) => run.ctx.waitUntil(w),
        });
      }
      logDeliveredSettleFailed(run.requestId, input.token.shard, again.overloaded === true ? "overloaded" : again.code, input.amount, run.lane !== null, run.lane?.alerts);
    })
    .catch(() => {
      logDeliveredSettleFailed(run.requestId, input.token.shard, "error", input.amount, run.lane !== null, run.lane?.alerts);
    });
  run.ctx.waitUntil(run.settlement.withheld);
}

/** What the withheld answer's hold resolution found, for the record (`emitted` waits for it) and the logs. */
export function withheldEnded(run: SettleRun, end: WithheldEnd, shard: HoldToken["shard"], cost = 0n, payable = 0n): void {
  // A late charge leaves the request unsettled: its answer was withheld, gray-jobs refunds the charge, its record carries none.
  const ended = withheldBilling(end);
  if (ended !== null) {
    run.settlement.billing = ended.billing;
    run.settlement.releaseReason = ended.releaseReason;
  }
  run.facts.privatePricingSession?.onWithheldEnded({
    requestId: run.requestId,
    outcome: end.kind === "released" ? "released" : end.kind === "charged" ? "charged" : "in_doubt",
    cost,
    payable,
    runOutbound: (call, countAsWait) => run.outbound.run(call, countAsWait),
    waitUntil: (w) => run.ctx.waitUntil(w),
  });
  logWithheld(end, run.requestId, shard, run.lane !== null, run.lane?.alerts);
}

/**
 * The model refused the request in an answer of its own, which the client gets as the upstream sent it
 * (inference.rs `Admission::refused_answer` on main): a Gemini answer whose prompt was blocked, or whose
 * candidates ended for a safety, recitation or no-image reason with nothing in them (@gray/protocol
 * `GeminiRefusal`). Every provider of the model would answer the request so, and Gemini itself answers it
 * with HTTP 200: as a refusal the upstream sends as a 4xx, it is not charged (the hold released,
 * `model_refused`, error category invalid_request), needs no usage, and the attempt counts neither for nor
 * against the route: no circuit, ranking, capacity or evidence sample, and a recovery probe's lease goes
 * back with the permit.
 */
export async function settleRefused(run: SettleRun, attempt: Attempt, reason: string): Promise<SettleOutcome> {
  run.budget.startPost();
  // The handles the refusal carries are stored before it is delivered, as an answer's are
  // (`store_unbilled_ids`): one that cannot be stored fails it, Gray's failure.
  const stored = await storeToolIds(run);
  if (stored !== null) return stored;
  // Refused by the model of the route that answered, the request was at fault: a refusal held for this
  // failover counts against neither route (`refused_answer`).
  const held = run.admitting.dispatcher?.settleHeld() ?? null;
  if (held !== null) dropHeld(run, held);
  endAttempt(run, attempt, { kind: "not_counted", reason: "request_refused" }, false, MODEL_REFUSED, { rejected: true });
  // Released, not delivered free: no usage was missing (`settleUncharged` is the delivery of an answer
  // its provider reported no usage for, `usage_missing`); the model refused the request.
  releaseHold(run, { reason: MODEL_REFUSED, detail: { refusal: reason, endpoint: attempt.route.record.endpointId, provider: attempt.route.record.operator, attempt: attempt.index } });
  return { ok: true };
}

/** The ledger's hold_mode of a text request: `expected` when the account held less than the bound, else `worst_case`. */
export function holdMode(heldMicrousd: number | null, boundMicrousd: number | null): "expected" | "worst_case" {
  return heldMicrousd !== null && boundMicrousd !== null && heldMicrousd < boundMicrousd ? "expected" : "worst_case";
}
