/** The settlement's pure steps (`InferenceRun.settle`, inference.ts): what an answer's end, usage and error body say, read without the request's state. */
import type { Outcome as EndpointOutcome, PermitToken } from "@gray/endpoint";
import { ERROR_BODY_LIMIT } from "@gray/errors";
import type { Sizing } from "@gray/holds";
import { type Json, isObject } from "@gray/json";
import { eqIgnoreAsciiCase } from "@gray/limits";
import { type ContentStart, type FinishReason, type HostedToolCalls, type HostedToolName, type OutputLimit, type OutputOverrun, type Protocol, type RequestedHostedTool, type Settlement, type AnswerEndFailure, AnswerEnd, DEFAULT_UNBOUNDED_TOOL_USES, GeminiRefusal, HOSTED_TOOL_NAMES, missingUsageReason, unfinished } from "@gray/protocol";
import type { FinishError } from "../image-usage.ts";
import type { SettleOutcome } from "../relay.ts";
import { outputOverhead, type Route } from "../routes.ts";
import { ERROR_DETAIL_BYTES, bounded } from "../sinks.ts";
import type { GatewaySnapshot, SupplierQuote } from "../snapshot.ts";
import type { Attempt, Answering, SettleEnd } from "./types.ts";

/**
 * The output a request may be billed for (`OutputLimit`): the client's own cap, whatever its serving route. The route's
 * declared output allowance widens the hold, the answer limit (`answerTokens`), and the hard refusal guard
 * (`(max_tokens + output_overhead_tokens) x candidates`), never the billing bound: an answer between the client's cap
 * and the hard guard is charged at the cap (default `charge_limit`) or refused (`refuse`), and an answer past the hard
 * guard is always refused uncharged.
 */
export function outputLimit(a: Answering, route: Route, overrun: OutputOverrun): OutputLimit {
  return { maxOutputTokens: a.outputCap, candidateCount: a.candidates, outputAllowance: route.record.outputOverheadTokens ?? 0, overrun };
}

/**
 * Whether the model's facts list image output (inference.rs `model_outputs_images`): its answers may carry generated
 * images, which the answer limit counts at the largest documented image per token (@gray/limits `IMAGE_BYTES_PER_TOKEN`).
 * Counted as text before, a Gemini image answer passed its limit and was cut.
 */
export function outputsImages(snapshot: GatewaySnapshot, model: string): boolean {
  return snapshot.facts?.[model]?.output_modalities.some((m) => eqIgnoreAsciiCase(m, "image")) === true;
}

/**
 * Whether the model's facts list output other than text (image, audio): an answer of it whose usage does not say what
 * it output may hold no text decode, so its throughput leaves it out (`answeredUsage`).
 */
export function outputsNonText(snapshot: GatewaySnapshot, model: string): boolean {
  return snapshot.facts?.[model]?.output_modalities.some((m) => !eqIgnoreAsciiCase(m, "text")) === true;
}

/**
 * The output tokens an attempt's throughput counts (docs/live-speed.md "Output speed"), or null when its output speed
 * cannot be told from it: the decode time runs from its first content, so it counts only the tokens generated after
 * that. The first rule that applies decides:
 *
 * 1. Not text alone (`textOnly`) or multiple candidates (`multiCandidate`): null; an image/audio output is no text
 *    decode, and multi-candidate usage sums all candidates while TTFT times candidate 0 alone.
 * 2. No time to first token (`timed`): the billed output; a buffered answer's throughput is not read from it.
 * 3. Reasoning reported above the billed output: null; the usage contradicts itself.
 * 4. Reasoning reported as 0: the billed output.
 * 5. No content start observed: null.
 * 6. Chat whose content started with reasoning: the billed output. Assumption: Chat streams its reasoning text
 *    (`reasoning_content`), so the first content is the reasoning's first token and nothing was generated before it.
 * 7. Reasoning reported above 0, the content not started by it: null; that reasoning ran before the first content.
 * 8. Visible content first and no sign the model reasoned: the billed output. Assumption: a model that reasoned without
 *    reporting it leaves a sign in its stream (a signature, a thinking block, a reasoning item).
 * 9. Otherwise: null.
 *
 * Where Gray read the streamed answer itself (`observedBytes`, the UTF-8 bytes of its text, reasoning and tool calls),
 * a count it returns is at most those bytes plus `OBSERVED_TOKEN_SLACK`: the usage is the supplier's word, and a relay
 * that answered one byte while reporting 4096 output tokens drew a throughput sample at the rate cap
 * (2026-12-15 audit, ranking gaming). Every token a byte-level BPE tokenizer decodes is at least one byte, so text,
 * reasoning and tool arguments a stream carried cannot hold more tokens than bytes; the slack covers what a model
 * generates without sending it as text (an end-of-turn token, a tool call's framing). Rules 3 and 7 already leave out
 * reasoning that was never streamed, the one large output a stream does not carry.
 */
export function throughputTokens(t: { readonly protocol: Protocol; readonly billed: number; readonly textOnly: boolean; readonly multiCandidate?: boolean; readonly timed: boolean; readonly reasoning: bigint | undefined; readonly start: ContentStart | undefined; readonly observedBytes?: number | undefined }): number | null {
  const counted = throughputTokensOfUsage(t);
  if (counted === null || t.observedBytes === undefined) return counted;
  return Math.min(counted, t.observedBytes + OBSERVED_TOKEN_SLACK);
}

/**
 * The tokens a streamed answer may hold beyond its bytes (`throughputTokens`): its end-of-turn token and the framing
 * of its tool calls, which a model generates and bills without streaming them as text. 64 holds the end and a few
 * calls' framing; a shorter honest answer is counted a little short, never long.
 */
export const OBSERVED_TOKEN_SLACK = 64;

function throughputTokensOfUsage(t: { readonly protocol: Protocol; readonly billed: number; readonly textOnly: boolean; readonly multiCandidate?: boolean; readonly timed: boolean; readonly reasoning: bigint | undefined; readonly start: ContentStart | undefined }): number | null {
  if (!t.textOnly || t.multiCandidate === true) return null;
  if (!t.timed) return t.billed;
  if (t.reasoning !== undefined && t.reasoning > BigInt(t.billed)) return null;
  if (t.reasoning === 0n) return t.billed;
  if (t.start === undefined) return null;
  if (t.start.kind === "reasoning" && t.protocol === "open_ai_chat") return t.billed;
  if (t.reasoning !== undefined && t.reasoning > 0n) return null;
  if (t.start.kind === "visible" && !t.start.reasoningSignal) return t.billed;
  return null;
}

/**
 * Whether an attempt is a sample of its route's speed for ranking (its time to first token, its throughput, its
 * buffered estimation point), or counts for availability alone. Not a sample: a model check (`modelCheck`), whose
 * answers a relay can recognise and serve from a cache, and an attempt of a request whose preference chose the routes
 * by name or price (`only`, `order`, `ignore`, a model tag or a level's allow list, `max_price`). Ranking reads speed to
 * choose among routes; a request that chose its own route is no sample of that choice, and a supplier could otherwise
 * send itself fast answers through a key of its own (2026-12-15 audit, ranking gaming). Every caller can open another
 * account, so the rule does not ask who owns the key: any request that named its routes is left out. Availability and
 * the circuit still count both kinds (routing/record.ts `addAttempt`): a recovery probe must still close its breaker.
 */
export function speedSampled(caller: { readonly modelCheck: boolean }, preference: { readonly only: readonly unknown[]; readonly order: readonly unknown[]; readonly ignore: readonly unknown[]; readonly narrowedBy: readonly unknown[]; readonly maxPrice: unknown }): boolean {
  if (caller.modelCheck) return false;
  return preference.only.length === 0 && preference.order.length === 0 && preference.ignore.length === 0 && preference.narrowedBy.length === 0 && preference.maxPrice === null;
}

/**
 * Whether a customer request explicitly pinned or ordered its routes (`only`, a layered allow list or `model@<ref>`
 * selector in `narrowedBy`, `order`, or `ignore` leaving exactly one supplier), excluding Gray's own model checks
 * (`caller.modelCheck`).
 *
 * Anti-griefing (2026-12-23): a customer who steers requests to a single supplier or explicit route cannot use
 * failures or declines on those requests to open its circuit breaker, delist it as declining, skew availability/ranking
 * samples, or inflate isolate decline/soft-capacity pressure. Supplier account/rate-limit rests (`restRoute`) still
 * file whoever asked so unpinned customers do not hit a dead or empty account. Ordinary multi-supplier `ignore`,
 * unrelated `ignore`, cross-band fallback, `max_price` alone, and Gray's own model checks are not pinned here.
 */
export function pinnedByCustomer(
  caller: { readonly modelCheck: boolean },
  preference: { readonly only: readonly unknown[]; readonly order: readonly unknown[]; readonly narrowedBy: readonly unknown[]; readonly ignore?: readonly unknown[] },
  ignoreSingleSupplier = false,
): boolean {
  if (caller.modelCheck) return false;
  return (
    preference.only.length > 0 ||
    preference.narrowedBy.length > 0 ||
    preference.order.length > 0 ||
    ((preference.ignore?.length ?? 0) > 0 && ignoreSingleSupplier)
  );
}

/**
 * Whether `preference.ignore` actively excluded at least one otherwise-eligible supplier and left exactly one
 * supplier (2026-12-23 anti-griefing).
 *
 * Shared by both text inference (`serve-model.ts` -> `admission.ts`) and non-text model APIs (`apis/intake.ts`):
 * - An `ignore` list that excludes nothing (e.g. an unrelated supplier on a 1-supplier model) returns `false`.
 * - An `ignore` list that leaves 2+ suppliers across all eligible routes/bands returns `false`.
 * - Returns `true` only when `eligibleBeforeIgnore` spans >= 2 distinct suppliers and `preference.admits(...)`
 *   narrows it to exactly 1 distinct supplier.
 */
export function ignoreNarrowedToSingleSupplier<R extends { readonly operator: string }>(
  preference: { readonly ignore: readonly unknown[]; readonly admits: (provider: string, supplier: string) => boolean },
  eligibleBeforeIgnore: readonly R[],
  refs: (route: R) => readonly [string, string],
): boolean {
  if (preference.ignore.length === 0 || eligibleBeforeIgnore.length === 0) return false;
  const beforeSuppliers = new Set<string>();
  const afterSuppliers = new Set<string>();
  for (const route of eligibleBeforeIgnore) {
    beforeSuppliers.add(route.operator);
    const [provider, supplier] = refs(route);
    if (preference.admits(provider, supplier)) afterSuppliers.add(route.operator);
  }
  return beforeSuppliers.size > 1 && afterSuppliers.size === 1;
}

/** The output tokens an answer may take: what the hold covers (at most the largest window when nothing bounds it), plus the endpoints' allowance, per candidate. */
export function answerTokens(sizing: Sizing, routes: readonly Route[], snapshot: GatewaySnapshot, model: string, candidates: number): bigint {
  const allowance = outputOverhead(routes);
  let output = sizing.heldOutput;
  const window = snapshot.models[model]?.window;
  const largest = snapshot.largestWindow;
  if (sizing.defaultCap && !sizing.writeCap && window === undefined && largest !== undefined && BigInt(largest) < output) output = BigInt(largest);
  return (output + allowance) * BigInt(candidates);
}

/**
 * An answer whose end is its chain's failure (`AnswerEnd`, `UNFINISHED_EMPTY`): refused uncharged with its code, as
 * any other answer defect is, so that a buffered one not yet committed may go to another route and either counts as
 * its supplier's invalid answer. Its words are the attempt's `error_detail`; no `gray.usage_refusal/1` event is
 * sent, since its usage is not what was refused (the event's codes are the three usage codes, lane-wire records.ts).
 * An answer that is also a Gemini refusal is this failure, not the model's refusal (`refusedOf`, the stream's
 * `settleRefused`): a candidate stopped for the supplier's account is the supplier's whatever the others say.
 */
export function answerEndFailed(attempt: Attempt, failure: AnswerEndFailure): SettleOutcome {
  attempt.errorDetail = bounded(failure.why, ERROR_DETAIL_BYTES);
  // The supplier's account limited by its vendor is the provider's own fault, whatever its code says to the traffic
  // evidence (`AttemptEvidence.providerFault`): the route's next check comes forward.
  if (failure.reason === "upstream_account_limited" && attempt.evidence !== undefined) attempt.evidence.providerFault = true;
  return { ok: false, code: failure.code, reason: failure.code, why: failure.why };
}

/**
 * The estimation's point an attempt's release carries (r24, docs/utility-routing.md): its answer's uncached and
 * cache-read input (`estInput`), for a charged success or a model check's (`charged`: no free delivery, no answer Gray
 * failed), read from an upstream known to have answered buffered (`upstreamTransfer` `buffered`: never a stream, a
 * Codex upstream's behind a buffered client among them, nor a Codex stack route's whose stack VM did not report it), with no
 * time to first token and at least one output token its throughput counts (`tokens`, `throughputTokens`: none for an
 * answer with image or audio output). The endpoint shard adds the measure's output tokens and latency beside it. Null
 * for any other attempt.
 */
export function estimationPoint(attempt: Pick<Attempt, "upstreamTransfer" | "timing" | "estInput">, charged: boolean, tokens: number | null): readonly [u: number, c: number] | null {
  if (!charged || attempt.upstreamTransfer !== "buffered" || attempt.timing.ttftMs !== null || tokens === null || tokens < 1) return null;
  return attempt.estInput ?? null;
}

/**
 * How a permit goes back whose attempt Gray stopped before anything was sent (a credential it cannot open,
 * a route whose mapping cannot be asked): Gray's own error, and for a recovery probe `not_dispatched`, so
 * the root gives the probe lease back as never sent and starts no clock for its waiters (the server's
 * `abandon_recovery` before `probe_sent`).
 */
export function unsentOutcome(permit: PermitToken): EndpointOutcome {
  return { kind: "not_counted", reason: permit.probeId !== null ? "not_dispatched" : "gray_error" };
}

/** An error body, read within ERROR_BODY_LIMIT bytes and until `until` (`upstream_errors::read`). */
export async function errorBody(response: Response, until: number, clock: () => number): Promise<Uint8Array> {
  if (response.body === null) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    while (length < ERROR_BODY_LIMIT) {
      let timer: ReturnType<typeof setTimeout> | null = null;
      const next = await Promise.race([reader.read(), new Promise<"timeout">((resolve) => (timer = setTimeout(() => resolve("timeout"), Math.max(0, until - clock()))))]);
      clearTimeout(timer);
      if (next === "timeout" || next.done) break;
      chunks.push(next.value);
      length += next.value.length;
    }
  } catch {
    // What arrived is what the rules read.
  } finally {
    reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(Math.min(length, ERROR_BODY_LIMIT));
  let at = 0;
  for (const c of chunks) {
    const n = Math.min(c.length, out.length - at);
    out.set(c.subarray(0, n), at);
    at += n;
    if (at >= out.length) break;
  }
  return out;
}

/**
 * The reason a refused usage releases its hold with, by why it was refused: the request log's and the
 * release's words for each `FinishError` (an image not counted apart is never refused, `deliveredFree`).
 */
export const REFUSED_AS: Readonly<Record<FinishError["kind"], string>> = {
  usage_missing: "upstream_usage_missing",
  upstream_usage: "upstream_usage_invalid",
  output_over_limit: "upstream_usage_exceeds_limit",
  image_usage_unsplit: "image_usage_unsplit",
};

/** `SettleEnd` of a buffered answer: its body, as `upstream` answered it, and the stop `parseResponse` read of it. */
export function bufferedEnd(upstream: Protocol, payload: Json, finish: FinishReason | null): SettleEnd {
  return { failure: AnswerEnd.of(upstream, payload), unfinished: unfinished(upstream, payload, finish) };
}

/**
 * The model's refusal a buffered answer of `upstream` is (a Gemini one's, `GeminiRefusal`), unless its end is its
 * chain's failure (`AnswerEnd`): a candidate stopped for the supplier's account fails the answer as the supplier's,
 * whatever its other candidates say.
 */
export function refusedOf(upstream: Protocol, payload: Json): string | undefined {
  if (upstream !== "gemini" || AnswerEnd.of(upstream, payload) !== undefined) return undefined;
  return GeminiRefusal.of(payload);
}

/**
 * The settlement of a buffered answer whose usage did not parse into counters (inference.rs `buffered`):
 * missing, saying what was missing, the usage object itself or a counter it is billed on.
 */
export function unreported(protocol: Protocol, rawUsage: Json | null): Settlement {
  return { kind: "missing", reason: isObject(rawUsage) ? missingUsageReason(protocol, rawUsage) : "the answer reported no usage object" };
}

/** An unbounded hosted tool whose observed count exceeded the default hold ceiling and was capped at settlement. */
export interface CappedHostedTool {
  readonly tool: HostedToolName;
  readonly observed: bigint;
  readonly billed: bigint;
}

/** Result of checking observed hosted tool counts against requested `max_uses` and route pricing. */
export type BoundedHostedToolsResult =
  | {
      readonly ok: true;
      readonly toolCalls: Partial<Record<HostedToolName, bigint>>;
      readonly observedToolCalls: Partial<Record<HostedToolName, bigint>>;
      readonly toolMaxUses: Partial<Record<HostedToolName, bigint | null>>;
      readonly activeTools: HostedToolName[];
      readonly capped: readonly CappedHostedTool[];
    }
  | { readonly ok: false; readonly reason: string; readonly why: string };

/** Header value naming each unbounded hosted tool whose billed count was capped at the hold ceiling. */
export function hostedToolBillingCapHeader(capped: readonly CappedHostedTool[]): string | null {
  if (capped.length === 0) return null;
  return capped.map((c) => `${c.tool}=${c.billed}`).join(",");
}

/**
 * Validates and filters observed hosted tool calls against the client's requested tools and their
 * `max_uses` caps (or `DEFAULT_UNBOUNDED_TOOL_USES` when unbounded, matching hold sizing in `routes.ts`),
 * only billing tools the route explicitly prices per call.
 *
 * - When the client explicitly declared `max_uses`, over-reported counts are refused so a provider
 *   cannot siphon unused token hold budget via fabricated tool invocations.
 * - When the client omitted a limit (`maxUses === null`, default hold = 20 uses), observed counts
 *   above the hold ceiling are capped at the hold ceiling (never zeroing out the turn and never
 *   marking an honest provider faulty) while reporting the capped tools for telemetry and response headers.
 */
export function boundedHostedToolCalls(
  requested: readonly RequestedHostedTool[],
  observed: HostedToolCalls | undefined,
  quote: Pick<SupplierQuote, "toolPrices">,
): BoundedHostedToolsResult {
  // `extractPricingFeatures` deduplicates `requested` by `HostedToolName`.
  const caps = new Map<HostedToolName, { limit: bigint; explicit: boolean }>();
  for (const reqTool of requested) {
    caps.set(reqTool.tool, {
      limit: reqTool.maxUses !== null ? BigInt(reqTool.maxUses) : DEFAULT_UNBOUNDED_TOOL_USES,
      explicit: reqTool.maxUses !== null,
    });
  }
  const observedTools = observed ?? {};
  const toolCalls: Partial<Record<HostedToolName, bigint>> = {};
  const observedToolCalls: Partial<Record<HostedToolName, bigint>> = {};
  const toolMaxUses: Partial<Record<HostedToolName, bigint | null>> = {};
  const activeTools: HostedToolName[] = [];
  const capped: CappedHostedTool[] = [];
  for (const k of HOSTED_TOOL_NAMES) {
    const count = observedTools[k];
    if (count === undefined || count <= 0n) continue;
    const cap = caps.get(k);
    if (cap === undefined || quote.toolPrices?.[k] === undefined) continue;
    if (count > BigInt(Number.MAX_SAFE_INTEGER)) {
      return { ok: false, reason: "upstream_usage_invalid", why: `hosted tool call count for ${k} exceeds safe integer range` };
    }
    if (count > cap.limit) {
      if (cap.explicit) {
        return {
          ok: false,
          reason: "hosted_tool_uses_exceed_max_uses",
          why: `hosted tool ${k} reported ${count} uses, exceeding limit of ${cap.limit}`,
        };
      }
      toolCalls[k] = cap.limit;
      observedToolCalls[k] = count;
      toolMaxUses[k] = null;
      activeTools.push(k);
      capped.push({ tool: k, observed: count, billed: cap.limit });
      continue;
    }
    toolCalls[k] = count;
    observedToolCalls[k] = count;
    activeTools.push(k);
  }
  return { ok: true, toolCalls, observedToolCalls, toolMaxUses, activeTools, capped };
}

/**
 * Prevents unrequested 1-hour cache writes from billing at a higher 1h tier than the default 5-minute
 * cache-write rate: when `!asksWrite1h` and `cacheWrite1hTokens > 0n`, clamps `quote.cacheWrite1h` to
 * `quote.cacheWrite` (falling back to `quote.input` when unset) for both customer charge and supplier
 * payable, while keeping reported token counters and `raw_usage` intact for ledger evidence verification
 * and traffic-evidence flagging.
 */
export function normalizeUnrequestedCacheWrite1h(quote: SupplierQuote, asksWrite1h: boolean, cacheWrite1hTokens: bigint): SupplierQuote {
  if (asksWrite1h || cacheWrite1hTokens <= 0n || quote.cacheWrite1h === null) return quote;
  const defaultWrite = quote.cacheWrite ?? quote.input;
  if (quote.cacheWrite1h <= defaultWrite) return quote;
  return { ...quote, cacheWrite1h: quote.cacheWrite };
}
