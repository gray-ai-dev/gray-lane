/**
 * A narrowed hold while its request runs (docs/holds-raise.md): the hold is sized for the price tier of the route tried
 * first, and raised in place before the request goes to a dearer route or is charged more than it holds. The states and
 * what each step does are @gray/holds `ladder.ts`; here are the amounts, the calls to the account shard, and what the
 * request's error, record and log say of a raise that did not come.
 *
 * A request without a cover (`run.settlement.cover` null) is held for its whole candidate set, as before: the bridge's
 * switch is off, the hold is a private pool's, or its first tier costs as much as the whole set.
 */
import { raiseWithRetry, type HoldToken, type RaiseRefusal, type RaiseResult, type RaiseUnanswered, type SettleInput, type ShardAddress, type ShardLocator, type ShardRaiseRpc } from "@gray/account";
import { emitStructuredLog } from "@gray/config/wide-log";
import { type ApiError, usd } from "@gray/errors";
import { type Hold, type KeySpend, type Ladder, type LadderEvent, type LadderAction, type RateBound, type TierRoute, fundedTier, holdBounds, expectedInputCost, includeRate, insufficientBalance, keySpendLimit, newLadder, Priced, rateBound, reduceLadder } from "@gray/holds";
import type { RoutingHoldRaise } from "@gray/routing";
import { laneSafeLog } from "../lane/hooks.ts";
import type { Route } from "../routes.ts";
import type { PrefixPlan } from "./billed-prefix.ts";
import { settleTiming, timing } from "./hold.ts";
import type { RunCore } from "./state.ts";

// ---------------------------------------------------------------- the amounts

/** What a route adds to a hold that covers it: the rate it is held at and its own allowances. Numbers only, so a cover keeps no body alive. */
export interface RoutePart extends TierRoute {
  readonly endpointId: string;
  /** The most input the request's own body costs at this route by what its endpoint billed for an earlier prefix (`byPrefix`); absent: the sizing's own, the body's. */
  readonly ownTokens?: bigint;
  readonly promptAllowance: bigint;
  readonly outputAllowance: bigint;
  /** What its relay may add to the prompt, in tokens. */
  readonly appendReserve: bigint;
  readonly toolCost: bigint;
}

/** What the whole candidate set's hold was sized from, for a hold of some of its routes at the same output cap. */
export interface CoverSizing {
  /** The hold of the whole set (sizing.ts `size`), its own input without any relay's reserve. */
  readonly hold: Hold;
  readonly heldOutput: bigint;
  /** The routes a smaller hold may cover: those of the request's own API. A translated body may be longer than the one sized here. */
  readonly parts: readonly RoutePart[];
}

/** The hold at any output cap; undefined when a part does not fit the arithmetic. */
export function pricedOf(hold: Hold): Priced | undefined {
  const bounds = holdBounds(hold);
  if (bounds === undefined) return undefined;
  return new Priced({
    ceiling: bounds.ceiling,
    inputCost: bounds.inputCost,
    expectedInputCost: hold.expected === undefined ? undefined : expectedInputCost(hold, hold.expected, bounds.inputCost ?? bounds.ceiling),
    outputQuantile: hold.expected?.outputQuantile,
    allowance: hold.outputAllowance,
    candidates: hold.outputCandidates,
    outputRate: hold.bound.output,
    toolCost: hold.toolCost,
  });
}

/** The most input tokens the request's own body can cost at `part`; undefined when nothing bounds it. */
const ownAt = (sizing: CoverSizing, part: RoutePart): bigint | undefined => part.ownTokens ?? sizing.hold.inputTokens;

const largest = (values: readonly bigint[]): bigint => values.reduce((a, b) => (b > a ? b : a), 0n);

/** M and H of a hold that covers `parts` alone, at the output cap the request is sent with. */
export function holdOver(sizing: CoverSizing, parts: readonly RoutePart[]): { readonly m: bigint; readonly expected: bigint | undefined } | null {
  let bound: RateBound = rateBound(sizing.hold.bound.billed);
  for (const part of parts) bound = includeRate(bound, part.rate, part.ttlAsRequested);
  const owns = parts.map((p) => ownAt(sizing, p));
  const own = owns.includes(undefined) ? undefined : largest(owns as bigint[]);
  const priced = pricedOf({
    ...sizing.hold,
    bound,
    promptAllowance: largest(parts.map((p) => p.promptAllowance)),
    outputAllowance: largest(parts.map((p) => p.outputAllowance)),
    inputTokens: own === undefined ? undefined : own + largest(parts.map((p) => p.appendReserve)),
    ...(sizing.hold.expected === undefined ? {} : { expected: { ...sizing.hold.expected, readRate: bound.cacheRead } }),
    toolCost: largest(parts.map((p) => p.toolCost)),
  });
  return priced === undefined ? null : { m: priced.bound(sizing.heldOutput), expected: priced.expected(sizing.heldOutput) };
}

// ---------------------------------------------------------------- the cover

/** The last dearer route passed over because its hold could not be raised: why, and the bound it needed. */
export interface HoldRaiseSkip {
  /** `unconfirmed` when no account shard said. */
  readonly reason: RoutingHoldRaise["reason"];
  readonly requiredMicrousd: bigint;
  /** What the shard said is left of the balance or the key's limit. */
  readonly left: bigint | null;
}

export interface HoldCover {
  state: Ladder;
  readonly sizing: CoverSizing;
  /** The routes the hold covers now, by endpoint id. */
  readonly covered: Set<string>;
  readonly keySpend: KeySpend;
  skip: HoldRaiseSkip | null;
  /** `settle_raise_failed` was said of this request: said once, whatever routes its answers came from. */
  failureNoted: boolean;
}

/** A hold narrowed to `head`'s tier, and what it holds; null when it would hold as much as the whole set (`full`). */
export function narrowedCover(sizing: CoverSizing, head: string, full: bigint, keySpend: KeySpend): { readonly cover: HoldCover; readonly m: bigint; readonly expected: bigint | undefined } | null {
  const first = sizing.parts.find((p) => p.endpointId === head);
  if (first === undefined) return null;
  // A route of the first's tier whose input is bounded higher waits for a raise as a dearer one does: covering it would
  // hold the first route for the other's count.
  const own = ownAt(sizing, first);
  const covered = fundedTier(first, sizing.parts, sizing.hold.bound.billed).covered.filter((p) => {
    const other = ownAt(sizing, p);
    return own === undefined || (other !== undefined && other <= own);
  });
  const over = holdOver(sizing, covered);
  if (over === null || over.m >= full) return null;
  return {
    cover: { state: newLadder(over.m, full), sizing, covered: new Set(covered.map((p) => p.endpointId)), keySpend, skip: null, failureNoted: false },
    m: over.m,
    expected: over.expected,
  };
}

/** The bound a hold that covers `endpointId` beside what it covers now must have: at most the whole set's, which covers every route. */
export function boundWith(cover: HoldCover, endpointId: string): bigint {
  const { sizing, state } = cover;
  const part = sizing.parts.find((p) => p.endpointId === endpointId);
  if (part === undefined) return state.full;
  const over = holdOver(sizing, [...sizing.parts.filter((p) => cover.covered.has(p.endpointId)), part]);
  return over === null || over.m > state.full ? state.full : over.m;
}

/**
 * The sizing with each route's input bounded by what its endpoint billed for an earlier prefix, where that is recorded
 * (billed-prefix.ts). Only for what is held first: the whole set's hold, which a raise and a charge may reach, stays the
 * body's, so a record that was wrong leaves the charge as it would have been.
 */
export function byPrefix(sizing: CoverSizing, plan: PrefixPlan): CoverSizing {
  const body = sizing.hold.inputTokens;
  if (body === undefined) return sizing;
  return {
    ...sizing,
    parts: sizing.parts.map((part) => {
      const chained = plan.chained.get(part.endpointId);
      return chained === undefined ? part : { ...part, ownTokens: body - (plan.bodyTokens - chained) };
    }),
  };
}

// ---------------------------------------------------------------- the calls

/** How a run raises: whether the bridge says it may narrow, and the shards' raise. Absent (the Workers gateway): no hold is narrowed. */
export interface HoldRaiser {
  readonly on: () => boolean;
  readonly locate: (address: ShardAddress) => ShardRaiseRpc;
}

export interface CoverRun extends RunCore {}

const raiser = (run: CoverRun): ((address: ShardAddress) => ShardRaiseRpc) => {
  const locate = run.deps.holdRaise!.locate;
  return (address) => ({ raise: (input) => run.outbound.run(() => locate(address).raise(input)) });
};

function apply(run: CoverRun, cover: HoldCover, event: LadderEvent): LadderAction {
  const { state, action } = reduceLadder(cover.state, event);
  if (action.kind === "invalid") throw new Error(`a hold in ${cover.state.phase} takes no ${event.kind}`);
  cover.state = state;
  return action;
}

/** The run holds what `result`'s token says from now on. */
function raised(run: CoverRun, token: HoldToken, held: number): void {
  const s = run.settlement;
  s.token = token;
  s.heldMicrousd = held;
  s.boundM = BigInt(token.bound);
  s.boundMicrousd = token.bound;
}

/**
 * Whether the hold covers `route`, raised first when it does not. Called with the route's permit in hand and before
 * anything is sent: false means the route is passed over (`hold_raise_refused`) and the permit goes back. `untilMs`: the
 * request's time for an answer.
 */
export async function coverRoute(run: CoverRun, route: Route, untilMs: number): Promise<boolean> {
  const cover = run.settlement.cover;
  const endpointId = route.record.endpointId;
  if (cover === null || cover.covered.has(endpointId)) return true;
  // Settled or released meanwhile (the client left): nothing goes anywhere, and nothing is raised.
  if (cover.state.phase !== "held" || run.settlement.holdDecided) return false;
  const needs = boundWith(cover, endpointId);
  const action = apply(run, cover, { kind: "route", needs });
  if (action.kind === "send") {
    cover.covered.add(endpointId);
    return true;
  }
  if (action.kind !== "raise") {
    // No raise left to change route with: why the last one failed, when it did.
    cover.skip = { reason: cover.skip?.reason ?? "unconfirmed", requiredMicrousd: needs, left: cover.skip?.left ?? null };
    return false;
  }
  const base = timing(run);
  const result = await raiseWithRetry(raiser(run), { token: run.settlement.token!, minBound: Number(action.target) }, { ...base, budgetMs: Math.min(base.budgetMs, untilMs - run.deps.clock()) });
  if (result.ok && !run.settlement.holdDecided) {
    raised(run, result.token, result.held);
    if (apply(run, cover, { kind: "raised", bound: BigInt(result.token.bound) }).kind === "send") {
      cover.covered.add(endpointId);
      return true;
    }
  } else apply(run, cover, { kind: !result.ok && result.code === "unanswered" ? "raise_unanswered" : "raise_refused" });
  cover.skip = { requiredMicrousd: needs, ...skipReasonOf(result) };
  return false;
}

function skipReasonOf(result: RaiseResult | RaiseUnanswered): Pick<HoldRaiseSkip, "reason" | "left"> {
  if (!result.ok && (result.code === "insufficient" || result.code === "account_closed")) return { reason: "balance", left: BigInt(result.available) };
  if (!result.ok && result.code === "key_limit") return { reason: "key_limit", left: BigInt(result.remaining) };
  // No answer, or a shard whose root gave none, says nothing of the hold; every other code is the shard's own refusal.
  // Raised, but the request was settled or released meanwhile: the shard refused nothing.
  const unknown = result.ok || result.code === "unanswered" || result.code === "unavailable";
  return { reason: unknown ? "unconfirmed" : "refused", left: null };
}

// ---------------------------------------------------------------- the settlement

/** Why a settlement's raise did not come (`settle_raise_failed`). */
export type SettleRaiseReason = "balance" | "key_limit" | "closed" | "cap" | "restart" | "ambiguous";

function settleReasonOf(result: RaiseRefusal | RaiseUnanswered): SettleRaiseReason {
  switch (result.code) {
    case "insufficient":
      return "balance";
    case "key_limit":
      return "key_limit";
    case "account_closed":
      return "closed";
    case "cap":
    case "unsupported":
      return "cap";
    case "restarted":
    case "ended":
      return "restart";
    default:
      return "ambiguous";
  }
}

/** What a settlement does with a cost above its hold once it asked for a raise. */
export type SettleRoom =
  /** The hold covers the cost, or no raise could change what is done with it. */
  | { readonly kind: "as_held" }
  /** The raise was refused: the usage is refused or charged up to the hold, as `reason` is logged. */
  | { readonly kind: "refused"; readonly reason: SettleRaiseReason }
  /** Nobody said whether the hold was raised: raised and charged later (`laterSettlement`), nothing released. `overloaded`: the shard was, so it is let alone first. */
  | { readonly kind: "later"; readonly overloaded: boolean };

/**
 * Asks for a raise to what an answer costs, before it is refused or charged up to its hold. Only a narrowed hold and only
 * for a cost the whole candidate set could have had; `clamps`: usage past the hold is charged the hold (`clampsToHold`).
 */
export async function raiseToSettle(run: CoverRun, cost: bigint, clamps: boolean): Promise<SettleRoom> {
  const cover = run.settlement.cover;
  if (cover === null || cost <= run.settlement.boundM || run.settlement.holdDecided || cover.state.phase !== "held") return { kind: "as_held" };
  const action = apply(run, cover, { kind: "usage", cost, clamps });
  if (action.kind !== "raise") return { kind: "as_held" };
  const result = await raiseWithRetry(raiser(run), { token: run.settlement.token!, minBound: Number(action.target) }, settleTiming(run));
  if (result.ok) {
    raised(run, result.token, result.held);
    apply(run, cover, { kind: "raised", bound: BigInt(result.token.bound) });
    return { kind: "as_held" };
  }
  // A root that did not answer (`unavailable`) says as little of the money as no answer at all.
  const unknown = result.code === "unanswered" || result.code === "unavailable";
  const next = apply(run, cover, { kind: unknown ? "raise_unanswered" : "raise_refused" });
  return next.kind === "settle_later" ? { kind: "later", overloaded: result.code === "unanswered" && result.overloaded === true } : { kind: "refused", reason: settleReasonOf(result) };
}

/** The account shards of a settlement whose raise nobody answered (`laterSettlement`). */
export interface LaterSettlement {
  readonly locate: ShardLocator;
  /** Whether a charge was ever sent: until one was, a refusal says that nothing will be charged. */
  readonly sent: () => boolean;
}

/**
 * The account shards for a settlement whose raise nobody answered: a settle raises its hold to the amount first. The
 * raised token is kept for the tries after it: it settles its hold for its own bound after a restart too, when the shard
 * raises that hold no more. A refused raise is the settlement's refusal, and no charge is sent.
 */
export function laterSettlement(run: CoverRun, inner: ShardLocator): LaterSettlement {
  const locate = raiser(run);
  let latest: HoldToken | null = null;
  let sent = false;
  return {
    sent: () => sent,
    locate: (address) => {
      const shard = inner(address);
      return {
        admit: (input) => shard.admit(input),
        count: (input) => shard.count(input),
        release: (input) => shard.release(input),
        settle: async (input: SettleInput) => {
          let token = latest ?? input.token;
          if (token.bound < input.amount) {
            const { attemptMs } = timing(run);
            const result = await locate(address).raise({ token, minBound: input.amount, waitMs: attemptMs });
            if (!result.ok) return result.code === "unavailable" ? { ok: false, code: "unavailable", message: result.message } : { ok: false, code: "bad_request", message: `the hold was not raised: ${result.code}` };
            raised(run, result.token, result.held);
            token = latest = result.token;
          }
          sent = true;
          return shard.settle({ ...input, token });
        },
      };
    },
  };
}

/**
 * An answer whose cost its narrowed hold does not cover and could not be raised to: what is not collected of it, once a
 * request, for the stop rule that adds these lines up (docs/holds-raise.md). To the log and, from an entry, to the alert
 * router, which does not read an entry's log. No workspace, key or model.
 */
export function noteSettleRaiseFailed(run: CoverRun, endpoint: string, uncollected: bigint, reason: SettleRaiseReason): void {
  const cover = run.settlement.cover;
  if (cover === null || cover.failureNoted) return;
  cover.failureNoted = true;
  const line = { level: "warn", event: "settle_raise_failed", request_id: run.requestId, endpoint, uncollected_microusd: Number(uncollected), reason };
  emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "warn" });
  run.lane?.alerts?.(line);
}

/** The money a `settle_raise_failed` line called uncollected came in after all: the same request id takes it off. */
export function noteSettleRaiseRecovered(run: CoverRun, endpoint: string, charged: number): void {
  const line = { level: "info", event: "settle_raise_recovered", request_id: run.requestId, endpoint, charged_microusd: charged };
  emitStructuredLog(run.lane === null ? line : laneSafeLog(line), { stream: "log" });
  run.lane?.alerts?.(line);
}

// ---------------------------------------------------------------- what the record and the client are told

/** The routing record's `hold_raise`: the reason and the bound the last such route needed, never the balance or the route. */
export function holdRaiseRecord(cover: HoldCover | null): RoutingHoldRaise | null {
  const skip = cover?.skip ?? null;
  return skip === null ? null : { reason: skip.reason, required_microusd: Number(skip.requiredMicrousd) };
}

/** The error of a request that sent nothing and passed a route over for its hold: what the hold needs and what is left. Null when nobody said what is left. */
export function holdRaiseRefusal(cover: HoldCover | null, nowMs: number): ApiError | null {
  const skip = cover?.skip ?? null;
  if (cover === null || skip === null || skip.left === null) return null;
  if (skip.reason === "balance") return insufficientBalance(skip.requiredMicrousd, skip.left, undefined, true);
  const { limitMicrousd, limitPeriod, resetMs } = cover.keySpend;
  const limit = limitMicrousd === undefined ? undefined : { amount: limitMicrousd, period: limitPeriod };
  return keySpendLimit(resetMs, limit, { left: skip.left, needed: skip.requiredMicrousd }, BigInt(nowMs));
}

/** `error` with a sentence on the dearer route that was passed over, its status and code unchanged. */
export function withHoldRaiseNote(error: ApiError, cover: HoldCover | null): ApiError {
  const skip = cover?.skip ?? null;
  if (skip === null || error.status < 429 || error.code === "key_spend_limit") return error;
  const needs = usd(skip.requiredMicrousd);
  const why =
    skip.reason === "balance"
      ? `your balance could not cover the ${needs} hold it needs`
      : skip.reason === "key_limit"
        ? `this API key's spend limit had no room for the ${needs} hold it needs`
        : skip.reason === "refused"
          ? `Gray could not raise this request's hold to the ${needs} it needs`
          : `the ${needs} hold it needs could not be confirmed in time`;
  return error.note(`A higher-priced provider was available, but ${why}.`);
}
