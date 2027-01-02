import {
  type AccountBlock,
  ApiError,
  type AttemptFailure,
  CLIENT_RETRY_AFTER_MAX_SECONDS,
  type Class,
  type ExhaustedAttemptFailure,
  type ExhaustedVerdict,
  type Next,
  type Outcome,
  type Repeat,
  type RetryConfig,
  type Scope,
  type Stop,
  NO_IMAGE,
  accountRefused,
  allThrottledOrPacing,
  bareOutcome,
  catalog,
  classCost,
  classDisposition,
  classFailure,
  evaluateExhaustedVerdict,
  isColdPass,
  isRefusal,
  leastRetryAfterMsOf,
  otherOperator,
  possibleWork,
  toolMayHaveRun,
  providerRequestForbidden,
  quotaRateLimited,
  rateLimited,
  requestRefusedByRoutes,
  retryAfterSeconds,
  sameOperator,
  stopOfSkip,
  timeLeftNeededMs,
  upstreamUnavailable,
  waitMs,
} from "@gray/errors";
import { emitStructuredLog } from "@gray/config/wide-log";
import { answeredFailure, type BlockLease, type BlockPass, type Outcome as EndpointOutcome, type PermitToken, type RefusalClass, type RefusalReason, type RetryRefusal } from "@gray/endpoint";
import { requestLimit, requestLimitSource } from "@gray/limits";
import type { Protocol } from "@gray/protocol";
import { bodyTooLarge } from "./body.ts";
import type { ShardChoice } from "./endpoints.ts";
import {
  attemptsSpent,
  canChooseAttempt,
  createFailoverState,
  isTerminalFailoverState,
  reduceFailover,
  type FailoverEvent,
  type FailoverMachineState,
  type FailoverState,
} from "./failover-machine.ts";
import { LARGE_BODY_RETRY_AFTER_SECONDS, stackPeerCapacityError } from "./lane/body-limits.ts";
import { BEDROCK_REQUEST_UNSUPPORTED, bedrockAccount } from "./lane/bedrock/route.ts";
import type { DispatchSkipLabel } from "./lane/dispatch-reasons.ts";
import { laneSafeLog } from "./lane/hooks.ts";
import type { Route } from "./routes.ts";
import type { Selection } from "./sinks.ts";

/**
 * The state and the decisions of a request's upstream attempts under one model's plan (the server's
 * `Dispatcher`, `Tried`, `HeldRefusal` and `Admission::fail_request`, crates/gray-gateway/src/
 * inference.rs; docs/runtime-operations.md "Retries"; docs/cloudflare-native/gateway.md section 5). The
 * rules are @gray/errors dispatch.ts (retry.rs); this module keeps what the request has tried and
 * decides from it, without I/O. The request path (inference.ts) acquires, waits, sends and reads, and
 * tells this module what happened:
 *
 * - `choose` names the next tier: A (another operator, at once) or B and C (an operator already tried,
 *   after a wait, paid from the workspace's retry budget at the route and limited by the route's retry
 *   concurrency, both held by the route's endpoint shard), or why no attempt may go (a `Stop`);
 * - `sent` notes an attempt that went, `pass` a route passed over without one; `coldPass` names the
 *   earliest route a cold path passed over before anything was sent (@gray/errors `isColdPass`: its permit
 *   was still being borrowed, or a lane pick was lost), and `repeatPass` undoes that pass for the request's
 *   one repeat (F2 D131, at every route since gateway.md section 14);
 * - `fail` notes an attempt that failed before its answer committed, and says how its permit goes back:
 *   counted against its route, not counted (a refusal held for the failover, an image the upstream did
 *   not draw, a failure after tool-call ids its route cannot know), or held until the failover settles (a
 *   refusing recovery probe);
 * - `commit` notes the answer that committed, `stopError` gives the client's error when none does.
 *
 * A vendor's block on a supplier's upstream account (release 4) steers a request away from that supplier
 * for its client and tool shape (@gray/endpoint `AccountBlockGates`, one per isolate): its routes go after
 * every other route and every repeat (`steered`), and one goes only if the request can take its gate's one
 * re-test lease then (`passGate`); otherwise it is passed over (`account_block`), and the request ends with
 * the failure it has, or with the block in Gray's words.
 */

/** The shape of a plan: what the dispatcher reads of the request and its routes. */
export interface DispatchPlan {
  /** The ranked plan: its head goes first, and after a failure its next route of an operator not yet tried. */
  readonly routes: readonly Route[];
  /** Every route that may serve the request (priced within the admitted bound when it goes). */
  readonly eligible: readonly Route[];
  /**
   * The routes that may serve it besides `eligible` once a relay declined it before any vendor call (`declinedAttempts`):
   * those only the preset's own availability floor left out, relaxed or not (routes.ts `presetFloorAlone`).
   * A decline is the relay's choice, never a failure, and the request goes on to the next route that may serve it.
   */
  readonly afterDecline?: readonly Route[];
  readonly retry: RetryConfig;
  /** `allow_fallbacks`: a route of an operator not yet tried may serve. Off, the request stays at one operator. */
  readonly otherOperators: boolean;
  /** The customer's order (provider references, in its order); empty when it named none. */
  readonly order: readonly string[];
  /** What a repeat could do to the supplier. */
  readonly scope: Scope;
  /** The tools its upstream runs are searches alone (@gray/errors `onlySearchTools`): a plain 503 may go to another operator. */
  readonly searchOnly?: boolean;
  /** The client marked the request as its own retry (x-stainless-retry-count >= 1). */
  readonly clientRetrying: boolean;
  readonly stream: boolean;
  /** A route of the conversation's tool-call issuer: its repeats go there first (the tool-call id line's `issuer`); never, until it lands. */
  readonly issued: (route: Route) => boolean;
  /** The position the customer's order gives a route (`Preference::position`); undefined when it names none. */
  readonly position: (route: Route) => number | undefined;
  /** Whether two independent suppliers returning the same ambiguous 403 stop dispatch and drop route blame (generation path only; callers must settle/drop deferred permits). */
  readonly corroborateAmbiguousForbidden?: boolean;
  /**
   * The account-block gates of the request's model and its client and tool shape (`AccountBlockGates`, read at
   * the clock); null when nothing is steered, as under a customer's order.
   */
  readonly blocks: BlockGates | null;
  /**
   * The suppliers admission steered the request away from, with the block their gate holds for its client and
   * tool shape (`Plan::steered`): paused, or unproven with its one re-test lease out. A supplier whose gate is
   * unproven with its lease free keeps its ranked place and is not here.
   */
  readonly steered: ReadonlyMap<string, AccountBlock>;
  /**
   * F2 D124': the account pool the route picks an account from per attempt (a confidential-lane relay,
   * in the lane), named by what its relay's scheduler is asked (relay, vendor, upstream model): a
   * credential failure there is that account's, so the route may be asked once more, for another
   * account (`repeat`'s tier C). Null on every route Gray holds one credential for, which is every
   * route the server has (a Rust deployment never serves a lane relay, D125 rust-2): with it null the
   * dispatcher is the server's.
   */
  readonly accountPool: (route: Route) => string | null;
  /**
   * Set when the request carries opaque provider-bound state: `always` for a Responses API's `encrypted_content`, which
   * the issuing account alone reads, so the first operator dialed keeps the request whatever its failure; `unless_no_work`
   * for Anthropic's `thinking.signature` and `redacted_thinking`. Under it pre-dial failures (`not_dialed`,
   * `relay_declined`, `connect`, `unsent`) and failures that prove no work was done (@gray/errors
   * `possibleWork`: 401 to 403, 429, before any 2xx) may still move to another operator; once an
   * attempt may have done work at an upstream vendor, or was refused there, the dispatcher locks to that operator (blocking
   * cross-operator failover and stopping model fallback chains).
   */
  readonly lockOperatorOnDial?: "always" | "unless_no_work" | null;
  /**
   * The request continues a response and is pinned to the endpoint that issued it (`run.admitting.pinned`): no other
   * route may serve it, so a bare decline there is answered as capacity (`Dispatcher.declinedWhilePinned`).
   */
  readonly continuationPinned?: boolean;
}

/**
 * When the account-block gates are read (`GateReading`), and the re-test lease the request's own attempt in flight
 * carries, which counts as given back: `at` null reads them as they stand now; a time to come (ms) reads what
 * they will say then if nothing else changes them, without touching them (`will_hold_off`).
 */
export interface GateReading {
  readonly own: BlockLease | null;
  readonly at: number | null;
}

/** Reading the gates now, with no attempt of the request in flight. */
export const NOW: GateReading = { own: null, at: null };

/** The account-block gates of one request's model and pattern, by supplier (@gray/endpoint `AccountBlockGates`). */
export interface BlockGates {
  /** The block whose gate holds the request off `supplier` as `reading` reads it; takes nothing. */
  holdsOff(supplier: string, reading: GateReading): AccountBlock | undefined;
  /** What the gate says of an attempt about to be sent to `supplier`: unproven with its lease free, it takes the lease. */
  pass(supplier: string): BlockPass;
}

/**
 * What the dispatcher's decisions read of the routes beyond their plan (`DispatchView`'s route reads): the request
 * path's (`PLAN_VIEW`: every route of the plan is priced, ranked in the plan's order, and its endpoint shard decides
 * its circuit and budget when the attempt asks), or a stated state in the conformance replay (area `dispatch`).
 */
export interface DispatchView {
  /** The route's quote lets the request go to it (`quotable`: no approved quote is required, or it has one). */
  quotable(route: Route): boolean;
  /**
   * `routes`, the untried routes of one operator already tried, as ranking orders them now without a probe
   * (`rank_repeats`, tier B): a route ranking leaves out is not among them.
   */
  rankRepeats(routes: readonly Route[]): Route[];
  /** The route takes ordinary traffic: its circuit is closed (`serves_ordinary`). */
  servesOrdinary(route: Route): boolean;
  /** The 95th percentiles of the route's latency and time to first token, in ms, when ranking has them. */
  latencyP95(route: Route): number | undefined;
  ttftP95(route: Route): number | undefined;
  /** The request's workspace may pay `cost` at the route from its retry budget (`budget_allows`). */
  budgetAllows(route: Route, cost: number): boolean;
}

/**
 * The request path's view: every route of the plan is priced (admission kept only quoted routes within the
 * bound), tier B ranks an operator's other routes in the plan's order, ranking has no per-route latency here
 * (gateway.md 13.2), and the endpoint shard answers for the circuit and the retry budget when a repeat reserves
 * its place (`DispatchEnv.retryTicket`) and acquires its permit.
 */
export function planView(plan: DispatchPlan): DispatchView {
  return {
    quotable: () => true,
    rankRepeats: (routes) => {
      const rank = new Map(plan.routes.map((r, i) => [r.record.endpointId, i]));
      return [...routes].sort((a, b) => (rank.get(a.record.endpointId) ?? Number.MAX_SAFE_INTEGER) - (rank.get(b.record.endpointId) ?? Number.MAX_SAFE_INTEGER));
    },
    servesOrdinary: () => true,
    latencyP95: () => undefined,
    ttftP95: () => undefined,
    budgetAllows: () => true,
  };
}

/** A decision the dispatcher took, for a reader of it (`Note`; the conformance replay records them). */
export type DispatchNote =
  | { readonly kind: "chose"; readonly chosen: Chosen }
  /** A repeat at a route that failed could not go, for this reason (`stallRepeat`). */
  | { readonly kind: "stalled"; readonly route: Route; readonly stop: Stop }
  /** A supplier's gate held an attempt at the route off, for the block; as the last resort or not. */
  | { readonly kind: "held_off"; readonly route: Route; readonly block: AccountBlock; readonly lastResort: boolean }
  /** What a supplier's gate said of an attempt about to go to the route (`passGate`). */
  | { readonly kind: "gate"; readonly route: Route; readonly pass: BlockPass };

/** The confidential lane's relay policy for a route (design v2 §C.5): go, pass the route over, or end the request with its error. */
export type PolicyStep = { readonly kind: "go" } | { readonly kind: "pass"; readonly label: string } | { readonly kind: "stop"; readonly stop: Stop | null; readonly error?: ApiError };

/**
 * What the dispatcher's loop reads of its request and does (`DispatchEnv`): the request path's attempts
 * (inference.ts), or a stated state in the conformance replay. The decisions are the dispatcher's own; this only
 * answers them and carries out what they decided. `A` is what an attempt holds once acquired, `T` a repeat's
 * place in its route's retry concurrency.
 */
export interface DispatchEnv<A, T> {
  /** The client left. */
  clientGone(): boolean;
  /** Now, in Unix ms: the clock of the request's deadlines and of the account-block gates. */
  now(): number;
  /** When the request's time for an answer runs out, and when its whole time does (ms). */
  readonly answerDeadline: number;
  readonly deadline: number;
  /** The jitter of a repeat's wait, in [0, 1). */
  jitter(): number;
  /** `route` is passed over for `label`: the record says so (and a recovery lease ranking took there goes back). */
  skipped(route: Route, label: string): void;
  /**
   * `route`'s circuit refused it where the server's ranking leaves such a route out (`Dispatcher.leaveOut`): the
   * record lists no skip, as the server's lists none of the routes its ranking left out; the request path counts it
   * toward a request every route of which was refused by its circuit (`all_endpoints_in_recovery`).
   */
  leftOut?(route: Route): void;
  /** A recovery lease ranking took at `route` for the request goes back. */
  abandonRecovery(route: Route): void;
  /**
   * `remaining`, the candidates tier A has left, ranked afresh with the head fixed (`settle_head`): the head, or
   * none and the routes ranking left out; a stop when the client left while ranking waited.
   */
  rerank(remaining: readonly Route[]): Promise<{ readonly head: Route | null; readonly leftOut: readonly Route[] } | Stop>;
  /**
   * Every candidate of tier A was passed over: the request path may wait for a recovery probe the shard of a route
   * passed over holds requests back for, and offer that route again (the server waits in its ranking,
   * `rank_awaiting_probes`); a stop when the client left meanwhile, null to choose again.
   */
  exhausted(): Promise<Stop | null>;
  /** Null when `route` can take the request's body, else the label it is passed over with (`admits`). */
  admits(route: Route): Promise<string | null>;
  /** The lane's relay policy for `route`, before anything is acquired there; `go` off the lane. */
  policy(route: Route): Promise<PolicyStep>;
  /**
   * Everything an attempt needs on `route` before it is sent (a repeat brings its `ticket`), or the label it is passed
   * over with. `circuit` when what refused it was the route's circuit (its breaker, its probe out, a rest), which the
   * request path learns only here and the server's ranking knows before (`serves_ordinary`, `rerank`): for a first
   * attempt or tier A the server's ranking would have left the route out (`leaveOut`); for a repeat it is the server's
   * check of the circuit after the wait (`same_operator`). A stated state (the replay) never says so: its acquire is
   * the server's `Route::acquire`.
   */
  acquire(route: Route, ticket: T | null): Promise<{ readonly ok: true; readonly acquired: A } | { readonly ok: false; readonly label: string; readonly facts?: PassFacts; readonly circuit?: true }>;
  /**
   * Whether `route`'s circuit, or a rest, keeps it out now: the route's endpoint shard refuses its permit for it (the
   * server's ranking leaves such a route out before steering and dispatch, `admit`, `rerank`; here only the shard
   * knows). Asked only of a route about to be passed over for another reason (its supplier's account block as the
   * last resort, the time left, its request limit), so that the request may still end as every route refused by its
   * breaker; a permit it gets goes back unsent. Absent (a stated state, the replay, whose ranking already left out
   * what it left out): it does not.
   */
  circuitOf?(route: Route): Promise<boolean>;
  /** What an attempt acquired goes back unsent: its supplier's gate held it off, or its budget could not be taken. */
  giveBack(acquired: A): void;
  /** A re-test lease the attempt took goes back: the attempt is not sent. */
  giveBackRetest(lease: BlockLease): void;
  /** A second opinion's pass through the gate of the refusal `outcome` at `route` (`second_opinion`); false when the gate holds it off. */
  secondOpinion(route: Route, outcome: Outcome): boolean;
  /**
   * A place in `route`'s retry concurrency for the repeat `choice`, which waits `waitMs` and costs `cost` of the
   * workspace's retry budget there (`retry_ticket`), or why none: the request path's endpoint shard checks its
   * breaker, the second opinion's gate and the budget there too. `circuit` when its breaker refused the repeat: there,
   * before the wait, the server's ranking leaves such a route out of the routes it repeats at (`rank_repeats`).
   */
  retryTicket(route: Route, choice: SameOperatorChoice, waitMs: number, cost: number): Promise<{ readonly ok: true; readonly ticket: T } | { readonly ok: false; readonly stop: Stop; readonly circuit?: true }>;
  /** A repeat's place goes back without its attempt. */
  giveBackTicket(ticket: T): void;
  /** What a repeat takes from the workspace's retry budget at `route` right before it is sent; false when it cannot. */
  budgetTake(route: Route, cost: number): boolean;
  /** A repeat waits `waitMs` first: the record says so. */
  backoff(waitMs: number): void;
  /** The wait before a repeat; false when the client left meanwhile. */
  wait(waitMs: number): Promise<boolean>;
  /** A decision taken. */
  note?(note: DispatchNote): void;
}

/** What the next attempt is (`next_attempt`): its route, what it acquired, how it was selected and chosen, and the re-test lease it carries; or why none goes. */
export type NextAttempt<A> =
  | { readonly kind: "attempt"; readonly route: Route; readonly acquired: A; readonly selection: Selection; readonly next: Next; readonly retest: BlockLease | null; readonly backoffMs: number | null }
  | { readonly kind: "stop"; readonly stop: Stop | null; readonly error?: ApiError };

/** A same-operator choice (tiers B and C). */
export type SameOperatorChoice = Extract<Choice, { readonly kind: "same_operator" }>;

/** What a client whose request no attempt was sent for is told (`NoAttempt`): an upstream's error as Gray tells it, or Gray's own refusal. */
export type NoAttempt = { readonly kind: "told"; readonly error: ApiError } | { readonly kind: "local"; readonly status: number; readonly code: string };

/**
 * What the client is told when the dispatcher stops for `stop` with no attempt failed (`no_attempt_error`): the
 * time for an answer ran out before one was sent, and no upstream answered; a body over the limit of the last
 * route left is the request's to change; routes of a supplier whose upstream account a block holds off were all
 * that was left (`heldOffBy`, the block that held off the latest of them): the client is told that block, as the
 * supplier would have told it, naming `model`. Otherwise no route could take the request. `protocol` is the
 * request's, whose body limit a 413 names.
 */
export function noAttemptError(stop: Stop, heldOffBy: AccountBlock | null, model: string, protocol: Protocol): NoAttempt {
  if (stop === "deadline") return { kind: "told", error: upstreamUnavailable() };
  if (stop === "request_body_limit") return { kind: "told", error: restoredBodyRefusal(protocol) };
  if (stop === "account_block" && heldOffBy !== null) return { kind: "told", error: accountRefused(model, heldOffBy) };
  return { kind: "local", status: 503, code: PROVIDER_AT_CAPACITY };
}

/**
 * 503 a request no route could take is told when the routes' capacity is why (Brief 10 S1, 2026-12-14): every
 * provider of the model is full, resting or declined. It replaces `provider_capacity_or_quote_unavailable`, which said
 * capacity and a price change in one sentence; a price change is `supplier_quote_unavailable` (`noRouteError`).
 */
export const PROVIDER_AT_CAPACITY = "provider_at_capacity";

/**
 * 503 a request no route could take is told when every candidate route passed over was refused because its
 * attested external upstream failed verification, pin matching, anchor availability, or quarantine checks.
 */
export const ATTESTED_UPSTREAM_UNAVAILABLE = "attested_upstream_unavailable";

/**
 * Retry delay for `503 attested_upstream_unavailable`: the entry re-checks an attested upstream roughly
 * every 10 s, so 30 s lets callers back off cleanly while verification or pin refreshes recover
 * (`docs/api-errors.md`).
 */
export const ATTESTED_UPSTREAM_RETRY_AFTER_S = 30n;

/** The skip labels that say a route's quote changed or went away (withdrawn, or priced above the request's admitted bound). */
export const QUOTE_SKIPS: ReadonlySet<string> = new Set(["route_inactive", "price_above_bound"]);

/** The skip labels that say an attested external upstream route was refused before any dial. */
export const ATTESTED_REFUSAL_SKIPS: ReadonlySet<string> = new Set([
  "route_anchors_unverified",
  "attested_refuse_unverified",
  "attested_refuse_pin_mismatch",
  "attested_refuse_equivocated_quarantined",
  "attested_refuse_translation_unsupported",
  "attested_cache_scope_unavailable",
]);

/**
 * Formats a Bedrock Converse encoder refusal JSON pointer (e.g. `"/text/format/type"`, `"/tools/0/type"`) into
 * a dotted parameter path (`"text.format.type"`, `"tools[0].type"`), or `null` when empty.
 */
export function bedrockParamPath(pointer: string): string | null {
  const trimmed = pointer.trim();
  if (trimmed === "" || trimmed === "/") return null;
  const parts = (trimmed.startsWith("/") ? trimmed.slice(1) : trimmed).split("/");
  let out = "";
  for (const raw of parts) {
    const seg = raw.replace(/~1/g, "/").replace(/~0/g, "~");
    if (seg === "") continue;
    if (/^[0-9]+$/.test(seg) && out.length > 0) out += `[${seg}]`;
    else out += out.length === 0 ? seg : `.${seg}`;
  }
  if (out.length === 0) return null;
  return out.length > 128 ? out.slice(0, 128) : out;
}

/**
 * 400 `unsupported_parameter` when every candidate route for the request was passed over because its Amazon Bedrock
 * Converse encoder refused the request body (`bedrock_request_unsupported`), with no upstream attempts sent and no
 * route skipped for capacity, quote, circuit, or other availability reasons.
 */
export function bedrockUnsupportedError(paramPointer: string): ApiError {
  const param = bedrockParamPath(paramPointer);
  const error = new ApiError(400, "unsupported_parameter").withHelp("docs");
  if (param === null) return error.withMessage("This model's provider does not support a parameter in this request.");
  return error.withParam(param).withMessage(`This model's provider does not support the '${param}' parameter or value.`);
}

/**
 * What a request no route could take is told (`noRouteError`): 400 `unsupported_parameter` when every candidate
 * route was refused by the Amazon Bedrock Converse encoder (`Dispatcher.bedrockUnsupportedParam`); 503
 * `attested_upstream_unavailable` with `Retry-After: 30` (`ATTESTED_UPSTREAM_RETRY_AFTER_S`) when every route
 * passed over was an attested external upstream refused before dialing (`Dispatcher.attestedRefusedOnly`); 503
 * `supplier_quote_unavailable` with no `Retry-After` when every route passed over was passed for its quote
 * (`Dispatcher.quoteChangedOnly`); otherwise 503 `provider_at_capacity` with the wait `noRouteRetryAfter` names.
 */
export function noRouteError(d: Dispatcher, cfg: { readonly endpointReportMs: number }, rebuildingMs: number | null = null, recoveryMs: number | null = null): ApiError {
  const unsupportedParam = d.bedrockUnsupportedParam();
  if (unsupportedParam !== null) return bedrockUnsupportedError(unsupportedParam);
  if (d.attestedRefusedOnly()) return new ApiError(503, ATTESTED_UPSTREAM_UNAVAILABLE).withRetryAfter(ATTESTED_UPSTREAM_RETRY_AFTER_S);
  if (d.quoteChangedOnly()) return new ApiError(503, "supplier_quote_unavailable");
  return noRouteRetryAfter(new ApiError(503, PROVIDER_AT_CAPACITY), d, cfg, rebuildingMs, recoveryMs);
}

/**
 * Short retry delay when every candidate route is exhausted by permit saturation (`noRouteRetryAfter`):
 * Gray's own offer concurrency cap was reached rather than an upstream rate limit, so a brief delay lets
 * callers back off without hammering saturated routes (`docs/api-errors.md`).
 */
export const PERMIT_SATURATION_RETRY_AFTER_S = 2n;

/**
 * `error`, the 503 of a request no route could take, with a `Retry-After` when:
 * 1. an endpoint shard did not give its permit because it had not heard from its root (`Dispatcher.shardsUnanswered`):
 *    such a shard answers `busy` for a report interval and then asks its root again, so the request may be served after
 *    `ENDPOINT_REPORT_MS`;
 * 2. a shard answered `busy` while its route's root storage was restarting (`rebuildingMs`, docs/request-path-availability.md M12);
 * 3. at least one candidate route was passed over for permit saturation (`Dispatcher.permitSaturated`): Gray's own
 *    offer concurrency cap was hit, so a short `PERMIT_SATURATION_RETRY_AFTER_S` (2 s) lets callers back off cleanly;
 * 4. an eligible route was left out because its circuit was open or it rested (`recoveryMs`, `recoveryLeftMs`): the
 *    wait until the first such route may serve again, never longer than the cooldown actually left. With permit
 *    saturation too, the shorter of the two.
 *
 * Non-capacity refusals (inactive routes, quotes above the admitted bound, lane policy/account/stack skips, or an empty
 * plan) keep no `Retry-After`.
 */
export function noRouteRetryAfter(error: ApiError, d: Dispatcher, cfg: { readonly endpointReportMs: number }, rebuildingMs: number | null = null, recoveryMs: number | null = null): ApiError {
  if (d.shardsUnanswered()) return error.withRetryAfter(retryAfterSeconds(cfg.endpointReportMs));
  if (rebuildingMs !== null) return error.withRetryAfter(retryAfterSeconds(rebuildingMs));
  const recovery = recoveryMs === null ? null : retryAfterSeconds(recoveryMs);
  if (d.permitSaturated()) return error.withRetryAfter(recovery !== null && recovery < PERMIT_SATURATION_RETRY_AFTER_S ? recovery : PERMIT_SATURATION_RETRY_AFTER_S);
  if (recovery !== null) return error.withRetryAfter(recovery);
  return error;
}

/**
 * The wait, in ms from `nowMs`, until the first route its circuit or a rest kept out of the request may serve again
 * (`recoveryEnds`: endpoint id -> the moment its shard named), or null when no route was kept out with a known end.
 */
export function recoveryLeftMs(ends: ReadonlyMap<string, number>, nowMs: number): number | null {
  return ends.size === 0 ? null : Math.max(0, Math.min(...ends.values()) - nowMs);
}

/**
 * The answer `told` (`Dispatcher.lastError`) when every attempt of the request was a relay's decline before any vendor
 * call (`Dispatcher.declinedEveryAttempt`): no vendor was dialed, so it is no provider error but the relays' capacity,
 * and the client gets what a request no route could take for capacity gets, 503 `provider_at_capacity`, through
 * `noRouteRetryAfter`. The owner's rule (2026-12-10): when Gray cannot serve, failover first, then 503 with Retry-After.
 * When `noRouteRetryAfter` names no wait for shards or permits, the declines' wait is the least a pacing decline stated
 * (at most `CLIENT_RETRY_AFTER_MAX_SECONDS`), else BARE_DECLINE_RETRY_AFTER_SECONDS when every decline was bare, else
 * `LARGE_BODY_RETRY_AFTER_SECONDS` (as `stackPeerCapacityError`); a route its circuit or a rest kept out that may serve sooner (`recoveryMs`) shortens it,
 * never lengthens it. After a failed early probe (`earlyProbeFailed`) the wait is the cooldown's end (`recoveryMs`)
 * instead, or a pacing decline's shorter stated wait. A more specific answer `lastError` already gave a decline (503 for a held model, a pinned
 * continuation, or bare declines at every eligible route; 429 with the stated pacing wait) stands. Any request with an
 * attempt that reached a vendor, or failed otherwise, keeps `told`, except the early probe a decline asked for
 * (`earlyProbeFailed`, inference/early-probe.ts `onlyEarlyProbeFailed`): it is answered as the declines it followed.
 * Declines count in no breaker; nothing is billed.
 */
export function declinedEverywhereAnswer(told: ApiError, d: Dispatcher, cfg: { readonly endpointReportMs: number }, rebuildingMs: number | null = null, recoveryMs: number | null = null, earlyProbeFailed = false): ApiError {
  if (!(d.declinedEveryAttempt() || earlyProbeFailed) || told.status === 503 || told.status === 429) return told;
  const error = noRouteRetryAfter(new ApiError(503, PROVIDER_AT_CAPACITY), d, cfg, rebuildingMs);
  if (error.retryAfter !== undefined) return error;
  const pacingMs = d.tried.leastRetryAfterMs;
  // After a failed early probe the route it tried serves no sooner than its cooldown's scheduled end, which the failure
  // left where it was, and the request's early probe is spent: the wait is that end, not the bare decline's default.
  // A pacing decline's stated wait, when shorter, still wins (2026-12-13).
  // Never past the ceiling every other Retry-After keeps (CLIENT_RETRY_AFTER_MAX_SECONDS).
  if (earlyProbeFailed && recoveryMs !== null) return error.withRetryAfter(retryAfterSeconds(Math.min(pacingMs ?? recoveryMs, recoveryMs, CLIENT_RETRY_AFTER_MAX_SECONDS * 1000)));
  const noWaitSeconds = d.tried.preDialDeclines.length > 0 && d.tried.preDialDeclines.every(Boolean) ? BARE_DECLINE_RETRY_AFTER_SECONDS : LARGE_BODY_RETRY_AFTER_SECONDS;
  const declineMs = pacingMs === undefined ? noWaitSeconds * 1000 : Math.min(pacingMs, CLIENT_RETRY_AFTER_MAX_SECONDS * 1000);
  return error.withRetryAfter(retryAfterSeconds(recoveryMs === null ? declineMs : Math.min(declineMs, recoveryMs)));
}

/**
 * 413 `request_body_limit` for a request whose only routes left would be sent the originals of the tool-call
 * ids they issued, in place of the client's shorter handles, and whose body is then larger than their API
 * takes (inference.rs `restored_body_refusal`): what a client that sent those originals itself would be refused.
 */
export function restoredBodyRefusal(protocol: Protocol): ApiError {
  const limit = requestLimit(protocol);
  return bodyTooLarge(protocol, Number(limit)).withMessage(
    `With the tool-call ids its provider issued in place of their handles, the request body is larger than ${limit} bytes, ${requestLimitSource(protocol)}. Send a smaller request (an agent can compact its conversation).`,
  );
}

/**
 * When an attempt bound of `boundMs` set at `now` cuts its attempt (`bound_fires`): `boundMs` after `now`, or at the
 * time for an answer (`answerDeadline`) if that comes first; and that moment on the gates' clock, on which it is now
 * `nowMs`.
 */
export function boundFires(now: number, nowMs: number, boundMs: number, answerDeadline: number): { readonly by: number; readonly fires: number } {
  const by = Math.min(answerDeadline, now + boundMs);
  return { by, fires: nowMs + Math.max(0, by - now) };
}

/** How a failed attempt closes, by what `fail` returned (`FailureEnd`). */
export type FailureEnd = "unvouched" | "restored_too_large" | "no_image" | "no_image_again" | "held" | "corroborated_forbidden" | "counted";

export function failureEnd(end: AttemptEnd): FailureEnd {
  if (end.corroboratedForbidden === true) return "corroborated_forbidden";
  if (end.ambiguousForbiddenHeld === true) return "counted";
  if (end.outcome.kind === "not_counted") {
    switch (end.outcome.reason) {
      case "unvouched_tool_ids":
        return "unvouched";
      case "restored_too_large":
        return "restored_too_large";
      case "no_image":
        return end.noImageAgain === true ? "no_image_again" : "no_image";
      case "request_refused":
        return "held";
      default:
        break;
    }
  }
  return "counted";
}

/**
 * The code a failed attempt's close names in the request record (`Dispatcher::fail`): after tool-call ids its
 * route cannot know, `unvouched` (TOOL_ID_CODES); for a restored body too large, `request_body_limit`; for no
 * image drawn, `upstream_no_image`; for a refusal held, the refusal's own code; for a corroborated ambiguous 403,
 * `provider_request_forbidden`; else `code`, why the attempt failed.
 */
export function attemptCode(end: FailureEnd, error: ApiError, code: string, unvouchedCode: string): string {
  switch (end) {
    case "unvouched":
      return unvouchedCode;
    case "restored_too_large":
      return "request_body_limit";
    case "no_image":
    case "no_image_again":
      return NO_IMAGE;
    case "held":
      return error.code;
    case "corroborated_forbidden":
      return "provider_request_forbidden";
    case "counted":
      return code;
  }
}

/**
 * Whether two routes belong to independent suppliers for corroborating an ambiguous 403 refusal:
 * - distinct operator workspaces (`record.operator`), AND
 * - when both are lane relays, distinct relay IDs (`record.lane.relayId`), AND
 * - when both are AWS Bedrock routes, distinct AWS accounts (`bedrockAccount`).
 * Two routes of one operator, or two accounts behind one relay, are never independent.
 */
export function independentSuppliers(a: Route, b: Route): boolean {
  if (a.record.operator === b.record.operator) return false;
  const relayA = a.record.lane?.relayId;
  const relayB = b.record.lane?.relayId;
  if (relayA !== undefined && relayA !== "" && relayB !== undefined && relayB !== "" && relayA === relayB) return false;
  const bedrockA = bedrockAccount(a.record);
  const bedrockB = bedrockAccount(b.record);
  if (bedrockA !== null && bedrockB !== null && bedrockA === bedrockB) return false;
  return true;
}

/** An ambiguous 403 attempt whose route blame is held until another attempt serves, corroborates, or the request stops. */
export interface HeldAmbiguousForbidden {
  readonly route: Route;
  readonly attempt: number;
  readonly permit: PermitToken;
  readonly retry: boolean;
  readonly signature: string;
  readonly code: string;
  readonly outcome: Outcome;
}

/** One route an attempt went to, in the order of its latest attempt. */
interface Sent {
  readonly route: Route;
  readonly operator: string;
  /** Its latest attempt's failure, null while in flight or served. */
  outcome: Outcome | null;
  /** Its latest attempt failed after sending tool-call ids the route cannot be expected to know. */
  unvouched: boolean;
  /** It declined the request before any vendor call (`relay_declined`): not asked it again (tier C). */
  declined: boolean;
  /**
   * Its relay refused this request or refused Gray before any vendor call without a transient condition:
   * not asked again within this request (tier C). Distinct from `Tried.preDialRefusals`: a relay 401, 403 or
   * 407 skips its route here without making the client's error `422 request_refused_by_routes`.
   */
  skipSameRoute: boolean;
}

/** What the attempts at one operator have been. */
interface OperatorTries {
  /** Attempts that repeated the request at it (tiers B and C), second opinions included. */
  repeats: number;
  /** Waits made before its repeats, which the backoff counts. */
  waits: number;
}

/**
 * `Retry-After` seconds on the answer for a model no route could serve before any vendor call: held at every route
 * (`Dispatcher.heldByEveryRoute`), or declined or held by every route with a hold among them (`Dispatcher.unavailableAtEveryRoute`). The floor the
 * answer names until the stack VM carries the next scheduled test of a held model (2026-12-12).
 */
export const MODEL_UNAVAILABLE_RETRY_AFTER_SECONDS = 60;

/**
 * The `Retry-After` of a request every route declined in the bare 503 `relay_declined` form, which states no wait
 * (2026-12-26). About the median duration of an answer, so a slot has a fair chance to be free by then, and a relay
 * that declines for another reason is not asked every 2 seconds.
 */
export const BARE_DECLINE_RETRY_AFTER_SECONDS = 5;

/**
 * What a model no route could serve is told when every eligible route is declining (`decliningSinceMs`, @gray/snapshot
 * declining.ts: its relay has declined every request for the model for hours): unavailable, not busy, so no Retry-After
 * and `x-should-retry: false` (Brief 10 S2-d, 2026-12-14: a client told Retry-After 60 retried every minute for over
 * 20 h). It lists again, and is served, once a route serves the model.
 */
export const PROLONGED_UNAVAILABLE_MESSAGE = "This model is currently unavailable across providers. Choose another model.";

/** What a request's attempts have been so far (`Tried`). */
export class Tried {
  private readonly failover: () => FailoverMachineState;
  readonly sent: Sent[] = [];
  /** Routes passed over without an attempt: not asked again within the request. */
  readonly passed = new Set<string>();
  /** Routes passed over for permit saturation (`label === "capacity"`) since the last failure. */
  readonly capacityPassed = new Set<string>();
  /** Routes passed over strictly for non-cold permit saturation (`facts.why === "busy" && !facts.borrowing && facts.retryAfterMs == null`) since the last failure. */
  readonly busyPassed = new Set<string>();
  /** Routes passed over because their Bedrock Converse encoder refused the request body (`bedrock_request_unsupported`) since the last failure. */
  readonly bedrockUnsupportedPassed = new Set<string>();
  /** First JSON pointer refused by the Bedrock Converse encoder since the last failure, or null. */
  bedrockUnsupportedParam: string | null = null;
  /** A route was passed over for its quote (`QUOTE_SKIPS`) since the last failure (`Dispatcher.quoteChangedOnly`). */
  quotePassed = false;
  /** A route was passed over because its attested upstream failed verification or pinning (`ATTESTED_REFUSAL_SKIPS`) since the last failure (`Dispatcher.attestedRefusedOnly`). */
  attestedRefusedPassed = false;
  /** A route was passed over for any other reason since the last failure, a size or account block aside (`Dispatcher.quoteChangedOnly`, `Dispatcher.attestedRefusedOnly`). */
  otherPassed = false;
  /** Why the routes passed over since the last failure were not sent the request (`Tried::skipped`). */
  lastSkip: string | null = null;
  /** The account pool of the route `lastSkip` names, if it has one (F2 D124', read only by the lane's terminal rule). */
  lastSkipPool: string | null = null;
  /**
   * A route was left out for its circuit since the last failure (`Dispatcher.leaveOut`): its key's circuit open, its
   * probe out, or a rest the isolate did not hold yet, where the server's ranking leaves such a route out before it
   * is chosen, and gives no reason for it (`rerank`'s left-out routes are passed, never skipped): so it is why nothing
   * was sent only when no other route passed over says why (`skipReason`). A circuit the server checks after a
   * repeat's wait is a reason like any other (`pass`, label `circuit`).
   */
  circuitPassed = false;
  /** The cold passes made before any attempt was sent, in order (read only by `Dispatcher.coldPass`). */
  readonly coldPasses: ColdPass[] = [];
  readonly operators = new Map<string, OperatorTries>();
  /** Second opinions sent through their gate. */
  secondOpinions = 0;
  /** A failure so far may have run a tool of the upstream's (@gray/errors `toolMayHaveRun`); read for a `side_effect` request alone. */
  toolMayHaveRun = false;

  constructor(failover: () => FailoverMachineState) {
    this.failover = failover;
  }

  /** Upstream attempts sent (projected directly from the canonical failover state machine). */
  get attempts(): number {
    return this.failover().attempts;
  }

  /** Pre-dial `relay_declined` / `relay_pacing_declined` attempts (zero vendor contact). */
  get declinedAttempts(): number {
    return this.failover().declinedAttempts;
  }

  /** The latest attempt followed a refusal of the request: after it at most one more attempt goes. */
  get followedRefusal(): boolean {
    return this.failover().followedRefusal;
  }

  /** The latest attempt of a `no_work_proven` request followed a failure that may have done work. */
  get followedWork(): boolean {
    return this.failover().followedWork;
  }
  /** The class of every failure so far and its exhausted-route verdict entry. */
  readonly classes: Class[] = [];
  readonly failures: ExhaustedAttemptFailure[] = [];
  /**
   * For each failure in `failures`, whether it was a relay's refusal of the request itself before any vendor call
   * that names no wait (`refusedPreDial`): the 503 `relay_declined` form without egress's pacing wait, or a
   * relay-local request-refusal 4xx (`relay_error_status` in `{400, 404, 413, 422}`). A 429 `stack_account_cooling`
   * decline, a relay auth/config refusal (`401`, `403`, `407`), and transient 4xx (`408`, `425`, `429`) are not.
   */
  readonly preDialRefusals: boolean[] = [];
  /**
   * For each failure in `failures`, the answer for the model held when it was a confidential lane relay's decline
   * while egress held every account of the route for the model (`end.decline_held`), or null. A held route is no
   * refusal of the request: a hold ends when a test of the model passes or its credential is replaced.
   */
  readonly heldAnswers: (ApiError | null)[] = [];
  /**
   * For each failure in `failures`, whether it was a relay's bare decline before any vendor call: the 503
   * `relay_declined` form without egress's pacing wait (`refusedPreDial` with `declined`). A relay-local request-refusal
   * 4xx is a pre-dial refusal and not a decline.
   */
  readonly preDialDeclines: boolean[] = [];
  /**
   * For each failure in `failures`, the answer for the model unavailable when the route could not serve it before any
   * vendor call: held (`heldAnswers`) or a bare decline (`preDialDeclines`), else null.
   */
  readonly unavailableAnswers: (ApiError | null)[] = [];
  /**
   * For each failure in `failures`, whether it was a relay's decline before any vendor call, in any form: bare, pacing,
   * cooling, held, or one whose form the relay did not send (`declined`). None of them reached a vendor.
   */
  readonly declines: boolean[] = [];

  /** Minimum stated `retryAfterMs` across throttled and pacing-declined attempts so far. */
  get leastRetryAfterMs(): number | undefined {
    return leastRetryAfterMsOf(this.failures);
  }
  /** Routes whose upstream drew no image for the request and said to send it again. */
  readonly noImage = new Set<string>();

  wasSent(route: Route): boolean {
    return this.sent.some((s) => s.route.record.endpointId === route.record.endpointId);
  }

  operatorTried(operator: string): boolean {
    return this.sent.some((s) => s.operator === operator);
  }

  /** Not sent to, not passed over. */
  untried(route: Route): boolean {
    return !this.wasSent(route) && !this.passed.has(route.record.endpointId);
  }

  /**
   * Notes that a route was passed over for `label` (`Tried::skipped`): the latest reason of the weightiest kind
   * since the last failure. A route passed over for anything else than the body's size (`request_body_limit`)
   * or a block on its supplier's account (`account_block`) is one the body fits and its supplier takes, which
   * is why nothing was sent: the client is told that (a busy route is a 503 it may retry), not a 413 telling it
   * to make a request smaller, or a block telling it that no provider takes it now. A size the client can
   * change goes before a block it cannot. The pool of the reason kept goes with it (F2 D124').
   */
  skipped(label: string, pool: string | null): void {
    if (QUOTE_SKIPS.has(label)) this.quotePassed = true;
    else if (ATTESTED_REFUSAL_SKIPS.has(label)) this.attestedRefusedPassed = true;
    else if (label !== "capacity" && label !== BEDROCK_REQUEST_UNSUPPORTED && label !== "account_block" && label !== "request_body_limit") this.otherPassed = true;
    const weight = (l: string) => (l === "account_block" ? 0 : l === "request_body_limit" ? 1 : 2);
    if (this.lastSkip === null || weight(label) >= weight(this.lastSkip)) {
      this.lastSkip = label;
      this.lastSkipPool = pool;
    }
  }

  /** Why the routes passed over since the last failure were not sent the request: `lastSkip`, else `circuit` when only circuits passed routes over. */
  skipReason(): string | null {
    return this.lastSkip ?? (this.circuitPassed ? "circuit" : null);
  }

  tries(operator: string): OperatorTries {
    let tries = this.operators.get(operator);
    if (tries === undefined) {
      tries = { repeats: 0, waits: 0 };
      this.operators.set(operator, tries);
    }
    return tries;
  }
}

/** How the next attempt goes (`Choice`). */
export type Choice =
  /**
   * Tier A: an untried route of an operator not yet tried, at once; for the first attempt, any route of the
   * plan. Not a route of a supplier the request is steered away from.
   */
  | { readonly kind: "other_operator" }
  /**
   * Tier A's last resort: an untried route of a supplier the request is steered away from, when no other
   * route of an operator not yet tried and no repeat at an operator already tried can take the attempt. It
   * goes only if the supplier's gate lets it through then (`passGate`).
   */
  | { readonly kind: "steered" }
  /** Tiers B and C: `target`, at an operator already tried, after a wait. */
  | {
      readonly kind: "same_operator";
      readonly target: Route;
      readonly repeat: Repeat;
      readonly sameRoute: boolean;
      /** The last failure at the target's operator: it decides the wait, the cost and the time the attempt needs. */
      readonly outcome: Outcome;
      /** The customer's order names `target` ahead of every untried operator's route: if it cannot go, it is passed over. */
      readonly ordered: boolean;
    };

export type Chosen = Choice | { readonly kind: "stop"; readonly stop: Stop };

/**
 * An attempt that refused its request while another attempt may still take it (`HeldRefusal`): what
 * the client is told unless that attempt serves the request, and what the refusal counts against its
 * route if it does.
 */
export interface HeldRefusal {
  /** The operator whose upstream refused; tier A leaves its routes. */
  readonly operator: string;
  readonly route: Route;
  /** The refusing attempt's index and permit: a refusal served by another operator is one failure of its route (`note`). */
  readonly attempt: number;
  readonly permit: PermitToken;
  /** The refusing attempt was itself a repeat at an operator already called. */
  readonly retry: boolean;
  readonly refusal: ApiError;
  /** The attempt after it went to the same operator (a second opinion or a repeat the upstream asked for). */
  sameOperator: boolean;
  /**
   * The upstream vendor's block on the supplier's account that refused it (`account_request`). If the attempt
   * after it then fails on its own account, the client gets that failure, which a later try can get past
   * there. In the other order, the usual one for a supplier the request was steered away from, a block after
   * another operator's failure that a later try can get past is dropped untold for that failure
   * (`failedBeforeBlock`). Served by another supplier, it counts against the route only through the block's gate.
   */
  readonly block: AccountBlock | undefined;
  /** An attempt after it was sent. */
  followed: boolean;
  /**
   * The refusing attempt carried a recovery probe: its permit goes back when the failover settles, so
   * that no other request probes the route meanwhile, as a failure when another operator served the
   * request (its spell ends and the cooldown starts), and as nothing otherwise.
   */
  readonly probe: boolean;
}

/** How a failed attempt's permit goes back to its endpoint shard (`fail`). */
export interface AttemptEnd {
  readonly outcome: EndpointOutcome;
  /** A refusal of the request, by class: the route's refused share. */
  readonly refusal?: RefusalClass;
  /** A second opinion refused again: its gate pauses. */
  readonly refusedAgain?: boolean;
  /** A refusing recovery probe: the release waits until the failover settles (`HeldRefusal.probe`). */
  readonly deferred?: boolean;
  /** First/uncorroborated ambiguous 403 whose route blame is deferred until the request settles or another independent supplier corroborates it. */
  readonly ambiguousForbiddenHeld?: true;
  /** Second independent supplier returned the same ambiguous 403 signature: stops dispatch and drops blame on both routes. */
  readonly corroboratedForbidden?: true;
  /** The route drew no image for this request a second time: its check would come forward (no traffic evidence on this gateway yet). */
  readonly noImageAgain?: boolean;
  /** The failure is evidence against the route by itself (a status no request causes, a provider fault in a code). */
  readonly blamesRoute?: boolean;
  /** `disposition` for the request log, when the failure had a status. */
  readonly disposition?: string;
  /**
   * The upstream answered as its own API allows and Gray failed the answer (`answered`, `answeredFailure`): the outcome is
   * its route's success, but no answer was delivered (no account-block gate hears it, its record says it failed).
   */
  readonly answered?: boolean;
  /** A counted failure's kind, as the server's close names it (`countedFailure`): its ranking sample's. */
  readonly failure?: AttemptFailure;
}

/**
 * The kind of a counted failure as the server's close names it (`close_attempt`'s `failure`): its class's
 * (`Class::failure`) for a failure before the answer committed, else what its code says: a body or stream cut off a
 * timeout, an unreachable upstream a transport failure, any other a protocol failure. `cls` null: a failure after the
 * answer committed (`fail_request`).
 */
export function countedFailure(cls: Class | null, code: string): AttemptFailure {
  const kind = cls === null || cls === "answer_defect" ? undefined : classFailure(cls);
  if (kind !== undefined) return kind;
  if (code === "upstream_body_incomplete" || code === "upstream_stream_incomplete") return "timeout";
  if (code === "upstream_unavailable") return "transport";
  return "protocol";
}

/** The refusal class an endpoint shard counts for the refused share (`refusal_class`). */
export function refusalClass(cls: Class): RefusalClass {
  return cls === "account_request" ? "account_request" : cls === "final_refusal" ? "final_refusal" : "refusal";
}

/** What a held refusal counts for against its route once a later attempt served its request (`ServedLater`). */
export interface ServedLater {
  /** The failure the route counts and the request log keeps on the refusing attempt; null: neither, and a recovery lease it carried goes back. */
  readonly failure: AttemptFailure | null;
  /** The failure counts as a repeat, which no circuit counts. */
  readonly repeat: boolean;
  /** The refusal is traffic evidence of a provider fault, which brings the route's next check forward. */
  readonly evidence: boolean;
}

/**
 * What a refusal held for a failover counts for once a later attempt served its request (`served_later`): a
 * vendor's `block` on the supplier's account nothing (its gate is how it counts against the route); any other
 * refusal one failed attempt of its route, a repeat when the refusing attempt was one (`retry`) or the serving
 * attempt went to the same operator (`sameOperator`), and, served by another operator, traffic evidence too.
 */
export function servedLater(block: AccountBlock | undefined, retry: boolean, sameOperator: boolean): ServedLater {
  if (block !== undefined) return { failure: null, repeat: false, evidence: false };
  return { failure: "rejected", repeat: retry || sameOperator, evidence: !sameOperator };
}

/**
 * The endpoint outcome of a failure that counts against its route: its class (`Class::failure`), or for
 * an answer defect what its code says (a body cut off as a timeout, any other as an invalid answer:
 * `close_attempt`). An attempt the upstream answered as its own API allows that Gray then failed (`answered`: tool
 * arguments the client's protocol cannot carry, Gray's own failure to account for the answer's tool-call ids,
 * @gray/endpoint `answeredFailure`) is its route's success, as the server closes it (`Some((true, 0))`,
 * `answered_by_upstream`).
 */
export function countedOutcome(cls: Class, code: string, answered: boolean): EndpointOutcome {
  if (answered) return { kind: "success" };
  // An answer defect counts as its code says (`failure_kind` None, then `close_attempt`'s reading).
  if (cls === "answer_defect") {
    if (code === "upstream_body_incomplete" || code === "upstream_stream_incomplete") return { kind: "supplier_failure", reason: "timeout" };
    if (code === "upstream_unavailable") return { kind: "supplier_failure", reason: "upstream_error" };
    return { kind: "supplier_failure", reason: "invalid_response" };
  }
  switch (classFailure(cls)) {
    case "transport":
    case "rejected":
      return { kind: "supplier_failure", reason: "upstream_error" };
    case "timeout":
      return { kind: "supplier_failure", reason: "timeout" };
    case "rate_limited":
      return { kind: "supplier_failure", reason: "rate_limited" };
    default:
      return { kind: "supplier_failure", reason: "invalid_response" };
  }
}

/**
 * The stop label a route passed over at acquisition names (`RouteUnavailable::label`, `Stop::of_skip`):
 * a full route is `capacity`, a route whose breaker is open or recovering, or that rests after a failure
 * (or that refuses a repeat for its breaker), is `circuit`, a withdrawn or unconfigured one names no route, and the retry refusals name
 * themselves. A shard that did not answer in time is treated as a full route: nothing was sent.
 */
export function skipLabel(reason: RefusalReason | RetryRefusal | "unanswered" | "price_above_bound" | "time_left"): DispatchSkipLabel {
  switch (reason) {
    case "busy":
    case "unanswered":
      return "capacity";
    case "breaker_open":
    case "breaker_recovering":
    case "circuit":
    // A resting route is passed over as one whose circuit is open (the server's ranking).
    case "resting":
      return "circuit";
    case "withdrawn":
    case "unconfigured":
      return "route_inactive";
    case "relay_decline_rest":
      return "relay_decline_rest";
    default:
      return reason;
  }
}

/**
 * A route a cold path passed over before anything was sent (@gray/errors `isColdPass`; gateway.md section 14):
 * its permit was still being borrowed when the wait ended (a new endpoint shard borrowing from a cold root:
 * production, 2026-10-22/23, every capacity 503 with no attempt), or its lane pick was lost (F2 D131).
 */
export interface ColdPass {
  readonly route: Route;
  /** The shard its permit was asked at, where the borrow is on its way; null for a lost pick. */
  readonly shard: ShardChoice | null;
  /** What the pass met (the acquire's reason, or the label), for the `cold_repeat` log line. */
  readonly why: string;
  /** The shard did not answer, was overloaded or failed: the repeat goes to another shard (`PassFacts.elsewhere`). */
  readonly elsewhere: boolean;
}

/** What a pass knows of its permit (`Dispatcher.pass`): whether it was still being borrowed, at which shard. */
export interface PassFacts {
  readonly borrowing: boolean;
  readonly shard: ShardChoice | null;
  readonly why?: string;
  /** Retry-After (ms) returned by the shard on refusal (non-null on `"busy"` means root storage is rebuilding, not saturation). */
  readonly retryAfterMs?: number | null;
  /** The repeat goes to another shard (endpoints.ts `Acquired.elsewhere`, docs/request-path-availability.md M4). */
  readonly elsewhere?: boolean;
  /** Refused request parameter JSON pointer when `label === BEDROCK_REQUEST_UNSUPPORTED`. */
  readonly param?: string;
}

/** Closed, content-free structured log shape emitted when a failover reducer rejects an illegal transition in production. */
export interface FailoverInvariantLogEntry {
  readonly level: "warn";
  readonly event: "failover_invariant_violation";
  readonly stage: FailoverState;
  readonly code: FailoverEvent["kind"];
  readonly reason: string;
  readonly attempt: number;
}

/** Optional `Dispatcher` runtime controls (early-probe carry-over and invariant-violation handling). */
export interface DispatcherOptions {
  readonly earlyProbeUsed?: boolean;
  /** `"throw"` fails loud (default under Vitest); `"log"` emits one closed lane-safe warn line and preserves bookkeeping (production default). */
  readonly invariantMode?: "throw" | "log";
  /** Optional sink receiving the `laneSafeLog`-filtered invariant entry in `"log"` mode instead of writing to stderr. */
  readonly onInvariantLog?: (entry: FailoverInvariantLogEntry) => void;
}

function isVitestRuntime(): boolean {
  const proc = (globalThis as { readonly process?: { readonly env?: Record<string, string | undefined> } }).process;
  return proc?.env?.VITEST === "true" || proc?.env?.VITEST === "1";
}

/** A failure the client may be told in place of later ones, with how many failures there were by then and the operator that failed. */
interface FailedBefore {
  readonly outcome: Outcome;
  readonly error: ApiError;
  readonly counted: number;
  readonly operator: string;
}

export class Dispatcher {
  readonly plan: DispatchPlan;
  /** Single canonical owner of this dispatch's failover lifecycle state (`failover-machine.ts`). */
  private failover: FailoverMachineState;
  private readonly invariantMode: "throw" | "log";
  private readonly onInvariantLog: ((entry: FailoverInvariantLogEntry) => void) | undefined;
  readonly tried: Tried;
  /** The last failure, and what the client is told if nothing gets past it. */
  last: { readonly outcome: Outcome; readonly error: ApiError } | null = null;
  /**
   * F2 D124'': the account pools where an attempt of this request failed with a credential failure
   * (class `credential`), at whichever relay and in whichever order. Read only by the lane's terminal rule.
   */
  readonly credentialPools = new Set<string>();
  /**
   * F2 D124': account pools whose scheduler answered no account for this request (a route of theirs
   * passed with `lane_account_unavailable`, D30). Their relay's `previous` only grows within the request
   * (D124'': one list per relay), so asking such a pool again is asking the same question: no pool
   * repeat goes to one.
   */
  readonly dryPools = new Set<string>();
  /** The last failure was a refusal of the request, not after tool-call ids its route cannot be expected to know. */
  refused = false;
  /** A refusal held while another attempt may still take the request. */
  held: HeldRefusal | null = null;
  /** Ambiguous 403 attempts whose route blame is held pending corroboration or settlement. */
  readonly ambiguousForbiddens: HeldAmbiguousForbidden[] = [];
  /** Set once two independent suppliers return the same ambiguous 403 signature: stops further dispatch at once. */
  corroboratedForbidden: { readonly signature: string; readonly firstRoute: Route; readonly secondRoute: Route } | null = null;
  /** Prior `tried.sent` entry displaced by `sent()` for the same endpoint, restored by `unsend()`. */
  private replacedSent: { readonly endpointId: string; readonly index: number; readonly entry: Sent } | null = null;
  /**
   * The next attempt goes to another operator (tier A, or its steered last resort) or none does: no repeat at an
   * operator already tried, not even a second opinion. Set by the lane entry for the one attempt after a vendor's 400
   * of a body a relay's software changed (`InferenceRun.relayChangeRefused`).
   */
  otherOperatorsOnly = false;
  /**
   * When `plan.lockOperatorOnDial` is set (the request carries opaque provider-bound state), the
   * operator of the first failed attempt that dialed an upstream vendor (not `unsent`, `declined`,
   * or `connect`) and, unless the lock is `always`, may have done work there (`possibleWork`) or refused the request. Once set, cross-operator failover and model fallback chains are blocked.
   */
  private dialedOperator: string | null = null;
  /** Under `lockOperatorOnDial`, the last failure that let the request move to another operator (it proved no work was done). */
  private failedUnlocked: FailedBefore | null = null;
  /**
   * That failure, once the operator the request moved to refused it: that operator may not read the state the request
   * carries, which the client could not know, so the client is told the failure before the move (`lastError`).
   */
  failedBeforeMove: FailedBefore | null = null;
  /** The operator of the last failed attempt. */
  private lastOperator: string | null = null;
  /**
   * The last failure was one on its provider's own account that a later try can get past: a timeout, a server
   * error, a broken or refused connection, a rate limit, an answer defect or no image drawn; not one after
   * tool-call ids its route cannot be expected to know, nor a size refusal of the body their originals made,
   * nor a refusal. Read when the failure is classified (`fail`).
   */
  private lastPassable = false;
  /**
   * When the last failures are blocks on suppliers' accounts the first of which followed another operator's
   * failure that a later try can get past, and none of which was that operator's own: that failure, which the
   * client is told if nothing gets past the blocks (`lastError`), with how many failures came before the first
   * block (their classes alone decide the error) and the operator that failed.
   */
  failedBeforeBlock: FailedBefore | null = null;
  /**
   * The suppliers whose account-block gate holds the request off, with the block: those admission steered it
   * away from, and any whose gate held an attempt off since (`passGate`). One whose gate then lets an attempt
   * through leaves it. Their routes go after every other route and every repeat (`steered`).
   */
  readonly steeredAway: Map<string, AccountBlock>;
  /** The block whose gate held off the latest steered route passed over (`holdOff`): what the client is told when that is why no attempt went at all. */
  heldOffBy: AccountBlock | null = null;
  /**
   * Routes that failed whose repeat (tier C) could not go since the last failure (their budget, retry
   * concurrency, circuit, gate or capacity, or a wait or an answer longer than the time left): `repeat` passes
   * them over for the next repeat, then a steered supplier's route. Cleared by the next failure.
   */
  private readonly stalled = new Set<string>();
  /** Why the latest such repeat could not go, unless a route was passed over after it (`pass`). */
  private stall: Stop | null = null;

  /** What the decisions read of the routes beyond the plan (`planView` unless a replay states it). */
  readonly view: DispatchView;

  constructor(
    plan: DispatchPlan,
    view: DispatchView = planView(plan),
    options: DispatcherOptions = {},
  ) {
    this.plan = plan;
    this.view = view;
    this.invariantMode = options.invariantMode ?? (isVitestRuntime() ? "throw" : "log");
    this.onInvariantLog = options.onInvariantLog;
    this.failover = createFailoverState(plan.retry.maxAttempts, options);
    this.tried = new Tried(() => this.failover);
    this.steeredAway = new Map(plan.steered);
  }

  /**
   * Surfaces a rejected reducer transition without silently dropping bookkeeping: throws in `"throw"` mode
   * (default under Vitest) and emits one closed `laneSafeLog`-filtered warning line in `"log"` mode (production).
   */
  private reportInvariantViolation(event: FailoverEvent["kind"], reason: string): void {
    const phase = this.failover.phase;
    if (this.invariantMode === "throw") {
      throw new Error(`failover_invariant_violation: event=${event} phase=${phase} reason=${reason}`);
    }
    const entry: FailoverInvariantLogEntry = {
      level: "warn",
      event: "failover_invariant_violation",
      stage: phase,
      code: event,
      reason,
      attempt: this.failover.attempts,
    };
    if (this.onInvariantLog !== undefined) {
      this.onInvariantLog(laneSafeLog(entry));
    } else {
      emitStructuredLog(laneSafeLog(entry), { stream: "warn" });
    }
  }

  /** Immutable snapshot of the canonical failover lifecycle state machine. */
  get failoverState(): FailoverMachineState {
    return this.failover;
  }

  /** How the attempt in flight was chosen after a failure. */
  get current(): Next {
    return this.failover.current;
  }

  /** Why no further attempt went, once the dispatcher gave up. */
  get stopped(): Stop | null {
    return this.failover.stop;
  }

  /** Endpoint id currently armed for the single `early_probe_after_decline`, or null. */
  get earlyProbeEndpoint(): string | null {
    return this.failover.earlyProbeEndpoint;
  }

  /** Whether this request has already consumed its single `early_probe_after_decline`. */
  get earlyProbeUsed(): boolean {
    return this.failover.earlyProbeUsed;
  }

  /** Endpoint id whose `early_probe_after_decline` permit was granted by the root, or null. */
  get earlyProbeTried(): string | null {
    return this.failover.earlyProbeTried;
  }

  /** Arms the request's single `early_probe_after_decline` for `endpointId` via `reduceFailover`; false if refused. */
  armEarlyProbe(endpointId: string, resting: boolean): boolean {
    const res = reduceFailover(this.failover, { kind: "arm_early_probe", endpointId, resting });
    if (!res.accepted) return false;
    this.failover = res.state;
    return true;
  }

  /** Records the root's grant/refusal for the currently armed `early_probe_after_decline` route. */
  consumeEarlyProbe(endpointId: string, granted: boolean): boolean {
    const res = reduceFailover(this.failover, { kind: "consume_early_probe", endpointId, granted });
    if (!res.accepted) return false;
    this.failover = res.state;
    return true;
  }

  /** Abandons an armed/granted-but-unsent early probe, returning to `declined` while keeping `earlyProbeUsed` true. */
  abandonEarlyProbe(): boolean {
    const res = reduceFailover(this.failover, { kind: "abandon_early_probe" });
    if (!res.accepted) return false;
    this.failover = res.state;
    return true;
  }

  /** Whether `route` is a supplier's whose account-block gate holds the request off: it goes after every other route and every repeat (`steered`). */
  steered(route: Route): boolean {
    return this.steeredAway.has(route.record.operator);
  }

  /**
   * The block whose gate holds the request off `route`'s supplier now: paused, or its one re-test lease out on
   * another attempt (`holds_off`). Undefined when nothing is steered, and while every supplier of the request's
   * model is held off alike, which leaves the order as it is, as at admission. Takes nothing.
   */
  holdsOff(route: Route, reading: GateReading = NOW): AccountBlock | undefined {
    const blocks = this.plan.blocks;
    // A customer's order is never steered.
    if (blocks === null || this.plan.order.length > 0) return undefined;
    const block = blocks.holdsOff(route.record.operator, reading);
    if (block === undefined) return undefined;
    return this.heldOffAlike(route.record.operator, reading) ? undefined : block;
  }

  /**
   * Whether the gate of every other supplier of the request's model holds the request off too: nothing is
   * steered then (`held_off_alike`). Reads the other suppliers' gates only, so what `supplier`'s gate said
   * stands as it was read.
   */
  heldOffAlike(supplier: string, reading: GateReading): boolean {
    const blocks = this.plan.blocks;
    if (blocks === null) return false;
    return this.eligible().filter((r) => r.record.operator !== supplier).every((r) => blocks.holdsOff(r.record.operator, reading) !== undefined);
  }

  /**
   * Lets an attempt about to go to `route` through its supplier's account-block gate (`pass_gate`): it goes
   * when the gate is open or absent, and when it is unproven, taking the gate's one re-test lease, which the
   * attempt carries. The supplier is no longer steered then. When the gate holds it off, the request is
   * steered away from the supplier, with the block, and the attempt does not go, unless every other supplier
   * is held off alike. The gate is read once, so an attempt goes to an unproven gate without its lease only then.
   */
  passGate(route: Route, note?: (note: DispatchNote) => void): { readonly ok: true; readonly lease: BlockLease | null } | { readonly ok: false; readonly block: AccountBlock } {
    const blocks = this.plan.blocks;
    if (blocks === null || this.plan.order.length > 0) return { ok: true, lease: null };
    const supplier = route.record.operator;
    const pass = blocks.pass(supplier);
    note?.({ kind: "gate", route, pass });
    if (pass.kind === "held_off" && !this.heldOffAlike(supplier, NOW)) {
      this.steeredAway.set(supplier, pass.block);
      return { ok: false, block: pass.block };
    }
    this.steeredAway.delete(supplier);
    return { ok: true, lease: pass.kind === "retest" ? pass.lease : null };
  }

  /**
   * The gate of `route`'s supplier held an attempt off, for `block` (`hold_off`): the request is steered away
   * from the supplier, whose routes wait for the last resort. A route met as that last resort is passed over
   * for `account_block` by the caller (`pass`, which the request log's skipped routes follow), and its block
   * is what the client is told when no attempt went at all.
   */
  holdOff(route: Route, block: AccountBlock, lastResort: boolean): void {
    if (this.failover.phase === "probing" && !this.failover.inFlight) this.abandonEarlyProbe();
    this.steeredAway.set(route.record.operator, block);
    if (lastResort) this.heldOffBy = block;
  }

  /**
   * A route that failed whose repeat cannot go now (`stop`) keeps only itself from the attempt: another
   * operator's repeat may go instead, then a steered supplier's route, which waits for nothing. Its reason is
   * why the request stops if nothing else can take the attempt.
   */
  stallRepeat(route: Route, stop: Stop): void {
    this.stalled.add(route.record.endpointId);
    this.stall = stop;
  }

  /** The operator this dispatcher locked to after a post-dial attempt on opaque provider state, or null. */
  get lockedOperator(): string | null {
    return this.dialedOperator;
  }

  /** Attempts that actually dialed (or are in flight to dial) an upstream, excluding pre-dial `relay_declined`. */
  nonDeclinedAttempts(): number {
    return this.tried.attempts - this.tried.declinedAttempts;
  }

  /** Whether any non-declined attempt has been sent (or is in flight) on this dispatcher. */
  hasNonDeclinedAttempt(): boolean {
    return this.nonDeclinedAttempts() > 0;
  }

  /**
   * Every route that may serve the request now: the plan's eligible routes, and once a relay declined it before any
   * vendor call, the routes only the preset's floor left out (`DispatchPlan.afterDecline`), after them.
   */
  eligible(): readonly Route[] {
    const more = this.plan.afterDecline;
    return more === undefined || more.length === 0 || this.tried.declinedAttempts === 0 ? this.plan.eligible : [...this.plan.eligible, ...more];
  }

  /** Whether cross-operator failover is currently allowed (`plan.otherOperators` and not locked to a dialed operator). */
  private allowsOtherOperators(): boolean {
    return this.plan.otherOperators && this.dialedOperator === null;
  }

  /**
   * Whether the request may go on to the next model its customer listed now that the dispatcher gave
   * up (`leaves_to_next_model`): this model had no route left, or every attempt it was allowed failed
   * before an answer committed, whether or not the upstream received it, server-run tools included (owner
   * decision 2026-10-16). Not when the client left, nor when the request's time ran out (a later model
   * would have none either), nor when an invariant failed, nor after an opaque-state turn already dialed
   * an upstream operator (`dialedOperator !== null`).
   */
  leavesToNextModel(): boolean {
    return this.corroboratedForbidden === null && this.stopped !== null && this.stopped !== "client_left" && this.stopped !== "deadline" && this.stopped !== "invariant" && this.dialedOperator === null;
  }

  /** The tier A candidates: for the first attempt every route of the plan not passed over; after a failure, the untried routes of operators not yet tried, when the request allows other operators. */
  otherCandidates(): Route[] {
    const first = this.tried.attempts === 0;
    return this.eligible().filter(
      (r) =>
        this.tried.untried(r) &&
        (first || (this.allowsOtherOperators() && !this.tried.operatorTried(r.record.operator))) &&
        this.view.quotable(r) &&
        !(this.held !== null && this.held.operator === r.record.operator),
    );
  }

  /**
   * The plan's route for the next tier A attempt: its head for the first attempt; after a failure, unless
   * an order applies, its next route of an operator not yet tried. Under an order the failover re-ranks.
   * Never a route of the other kind than `lastResort` asks for, which the plan may not hold in its place
   * (ranking left it out at admission, or its supplier was steered away from since).
   */
  preferred(lastResort: boolean): Route | undefined {
    const first = this.tried.attempts === 0;
    if (!first && this.plan.order.length > 0) return undefined;
    const candidates = new Set(this.otherCandidates().map((r) => r.record.endpointId));
    return this.plan.routes.find((r) => this.steered(r) === lastResort && candidates.has(r.record.endpointId));
  }

  /**
   * Whether a timeout of the attempt about to go to `route` at `fires` (ms), when its bound would cut it, could
   * be followed by a tier A attempt, as `choose` would decide it then (`follows_timeout`): the request has an
   * attempt left after this one, this attempt follows no refusal and, for a request that must prove no work was
   * done, no failure that may have done work; and another operator not yet tried has a route tier A would still
   * offer and whose gate would let it through then, a pause that has ended by then over and the attempt's own
   * re-test lease (`own`) given back (release 4 round 3: 0fcf777a0, 985672c36).
   */
  followsTimeout(route: Route, fires: number, own: BlockLease | null): boolean {
    const plan = this.plan;
    const timeout: Outcome = bareOutcome("timeout", 0);
    return (
      (plan.lockOperatorOnDial ?? null) === null &&
      this.allowsOtherOperators() &&
      !attemptsSpent(this.failover, 1) &&
      !this.tried.followedRefusal &&
      !this.tried.followedWork &&
      otherOperator(timeout, plan.scope) === null &&
      this.eligible().some(
        (r) =>
          r.record.operator !== route.record.operator &&
          !this.tried.operatorTried(r.record.operator) &&
          this.tried.untried(r) &&
          this.view.quotable(r) &&
          !(this.held !== null && this.held.operator === r.record.operator) &&
          this.holdsOff(r, { own, at: fires }) === undefined,
      )
    );
  }

  /**
   * The bound of an attempt about to go to `route` until its first bytes after the response headers
   * (`attempt_bound`), when UPSTREAM_ATTEMPT_SECONDS is set (`seconds`): for a stream only, only while a timeout
   * here could be followed by an attempt at an operator not yet tried (`followsTimeout`, read at the moment the
   * bound fires, the attempt's own re-test lease `own` given back), and not on a route whose measured time to first
   * token is longer than the bound.
   */
  attemptBound(route: Route, own: BlockLease | null, now: number, seconds: number | null, answerDeadline: number): number | null {
    if (seconds === null) return null;
    const boundMs = seconds * 1000;
    const { by, fires } = boundFires(now, now, boundMs, answerDeadline);
    const other = this.followsTimeout(route, fires, own);
    const ttft = this.view.ttftP95(route);
    const slower = ttft !== undefined && ttft > boundMs;
    return this.plan.stream && other && !slower ? by : null;
  }

  /**
   * The next attempt, acquired and through its supplier's gate, with how it was selected and chosen
   * (`next_attempt`); or why none goes. Every route passed over and every repeat that could not go on the way is
   * noted, so the next choice leaves them out.
   */
  async nextAttempt<A, T>(env: DispatchEnv<A, T>): Promise<NextAttempt<A>> {
    for (;;) {
      // No route is asked for another attempt after its client left (no one would read it, and its customer
      // would pay). A request whose last failure allows no further attempt ends with that failure.
      if (this.last === null && env.clientGone()) return { kind: "stop", stop: "client_left" };
      const chosen = this.choose();
      env.note?.({ kind: "chose", chosen });
      if (chosen.kind === "stop") {
        // If prior attempts only ended in pre-dial `relay_declined` (zero vendor contact), still give
        // any `breaker_recovering` route held in `env.exhausted()` its probe wait before stopping.
        if (
          chosen.stop !== "attempts" &&
          chosen.stop !== "client_left" &&
          chosen.stop !== "deadline" &&
          !this.hasNonDeclinedAttempt() &&
          canChooseAttempt(this.failover) &&
          (this.tried.attempts === 0 || this.allowsOtherOperators())
        ) {
          const waited = await env.exhausted();
          if (waited !== null) return { kind: "stop", stop: waited };
          if (this.otherCandidates().length > 0) continue;
        }
        return { kind: "stop", stop: chosen.stop };
      }
      if (env.clientGone()) return { kind: "stop", stop: "client_left" };
      // The time for an answer ran out: an attempt started now would time out at once.
      if (env.now() >= env.answerDeadline) return { kind: "stop", stop: "deadline" };
      if (chosen.kind === "other_operator" || chosen.kind === "steered") {
        const got = await this.otherOperatorAttempt(env, chosen.kind === "steered");
        // Every candidate was passed over: choose again.
        if (got === null) continue;
        if (got.kind === "stop") return got;
        return { ...got, next: this.tried.attempts === 0 ? "none" : "other_operator", backoffMs: null };
      }
      const next: Next = chosen.repeat.kind === "second_opinion" ? "second_opinion" : chosen.sameRoute ? "same_route" : "same_operator";
      const got = await this.sameOperatorAttempt(env, chosen);
      if (got.kind === "acquired") return { kind: "attempt", route: chosen.target, acquired: got.acquired, selection: chosen.sameRoute ? "same_route" : "rerank", next, retest: got.retest, backoffMs: got.backoffMs };
      // A policy refusal is never passed over: it ends the request where it is (design v2 §C.5, B7).
      if (got.kind === "refused") return { kind: "stop", stop: got.stop, ...(got.error === undefined ? {} : { error: got.error }) };
      const stop = got.stop;
      // A route that can never take the body was passed over: another of its operator's, or of another operator,
      // may. The client leaving holds for any route, and so does a wait that ended past the time for an answer.
      if (stop === "request_body_limit") continue;
      if (stop === "client_left" || (stop === "deadline" && env.now() >= env.answerDeadline)) return { kind: "stop", stop };
      // A route the customer's order put ahead of an untried operator's that cannot go now, and tier B's other
      // route of an operator already tried, are passed over like a full route, and the routes that failed are
      // asked as they would be without them: an operator's second route never leaves a request fewer attempts
      // than one route would. One whose circuit refused it before the wait is one the server's ranking would not
      // have offered (`rank_repeats`): left out, no reason.
      if (chosen.ordered || !chosen.sameRoute) {
        if (!this.tried.passed.has(chosen.target.record.endpointId)) {
          if (got.circuit === true) this.leaveOutRoute(env, chosen.target);
          else this.passRoute(env, chosen.target, stop);
        }
        continue;
      }
      // A route that failed whose repeat cannot go now keeps only itself from the attempt: another operator's
      // repeat may go instead, then a steered supplier's route, which waits for nothing. Its reason is why the
      // request stops if nothing else can take the attempt.
      this.stallRepeat(chosen.target, stop);
      env.note?.({ kind: "stalled", route: chosen.target, stop });
    }
  }

  /**
   * Tier A (`other_operator`): the plan's route for this attempt, or the best of the candidates ranked afresh,
   * acquired at once; of the suppliers the request is steered away from when `lastResort`, of the others
   * otherwise. Null when every candidate was passed over or steered away from.
   */
  private async otherOperatorAttempt<A, T>(env: DispatchEnv<A, T>, lastResort: boolean): Promise<{ readonly kind: "attempt"; readonly route: Route; readonly acquired: A; readonly selection: Selection; readonly retest: BlockLease | null } | { readonly kind: "stop"; readonly stop: Stop | null; readonly error?: ApiError } | null> {
    const plan = this.plan;
    const first = !this.hasNonDeclinedAttempt();
    let preferred = this.preferred(lastResort);
    for (;;) {
      let route: Route;
      let selection: Selection;
      if (preferred !== undefined) {
        route = preferred;
        preferred = undefined;
        selection = "plan";
      } else {
        // A steered supplier's routes are ranked apart, as admission puts them after every other route.
        const remaining = this.otherCandidates().filter((r) => this.steered(r) === lastResort);
        if (remaining.length === 0) {
          const stop = await env.exhausted();
          return stop === null ? null : { kind: "stop", stop };
        }
        const ranked = await env.rerank(remaining);
        if (typeof ranked === "string") return { kind: "stop", stop: ranked };
        if (ranked.head === null) {
          // Ranking left every candidate out (each cooling down after failures): none is a candidate of this
          // request any more.
          for (const r of ranked.leftOut) this.tried.passed.add(r.record.endpointId);
          return null;
        }
        route = ranked.head;
        selection = "rerank";
      }
      // A route whose supplier's gate holds the request off now goes after every other route and every repeat,
      // and as that last resort is passed over. Otherwise the gate's re-test lease, if the gate is unproven, is
      // taken below, once the attempt has what it needs.
      // Each pass below is of a route the server's ranking kept: one whose circuit is open, or that rests, it left out
      // before any of them (`keptOut`), so a request whose every route is refused by its breaker ends as that.
      const held = this.holdsOff(route);
      if (held !== undefined) {
        if (lastResort && (await this.keptOut(env, route))) continue;
        this.holdOffRoute(env, route, held, lastResort);
        continue;
      }
      // A buffered attempt after a failure that the request's deadline would cut off is supplier work nobody
      // pays for: a route whose latency p95 is longer than the time left is passed over. The first attempt has
      // the whole deadline, which is the client's.
      if (!plan.stream && !first && timeLeftNeededMs(this.last?.outcome, this.view.latencyP95(route), false, false) > env.deadline - env.now()) {
        if (await this.keptOut(env, route)) continue;
        this.passRoute(env, route, "time_left");
        continue;
      }
      const admits = await env.admits(route);
      if (admits !== null) {
        if (await this.keptOut(env, route)) continue;
        this.passRoute(env, route, admits);
        continue;
      }
      // Weighing a large body may have waited for its turn (inference/heavy-step.ts).
      if (env.clientGone()) return { kind: "stop", stop: "client_left" };
      if (env.now() >= env.answerDeadline) return { kind: "stop", stop: "deadline" };
      const policy = await env.policy(route);
      if (policy.kind === "pass") {
        this.passRoute(env, route, policy.label);
        continue;
      }
      if (policy.kind === "stop") return { kind: "stop", stop: policy.stop, ...(policy.error === undefined ? {} : { error: policy.error }) };
      const acquired = await env.acquire(route, null);
      if (!acquired.ok) {
        // Its circuit: the server's ranking would not have offered the route (its plan, `rerank`).
        if (acquired.circuit === true) this.leaveOutRoute(env, route);
        else this.passRoute(env, route, acquired.label, acquired.facts);
        continue;
      }
      const gate = this.passGate(route, env.note?.bind(env));
      if (!gate.ok) {
        // Another attempt took the lease meanwhile: what this one acquired goes back.
        env.giveBack(acquired.acquired);
        this.holdOffRoute(env, route, gate.block, lastResort);
        continue;
      }
      return { kind: "attempt", route, acquired: acquired.acquired, selection, retest: gate.lease };
    }
  }

  /**
   * Tiers B and C (`same_operator`): `choice.target`, at an operator already tried. Everything that could stop it
   * is checked before the wait, which holds only the retry concurrency's place and the second opinion's gate; after
   * the wait the presence, deadline and circuit are checked again, and the attempt acquires what a first attempt
   * does and passes its supplier's account-block gate as any attempt does, or `target` is passed over. The budget is
   * taken right before the send, so a repeat that is never sent takes nothing.
   */
  private async sameOperatorAttempt<A, T>(
    env: DispatchEnv<A, T>,
    choice: SameOperatorChoice,
  ): Promise<{ readonly kind: "acquired"; readonly acquired: A; readonly retest: BlockLease | null; readonly backoffMs: number } | { readonly kind: "stop"; readonly stop: Stop; readonly circuit?: true } | { readonly kind: "refused"; readonly stop: Stop | null; readonly error?: ApiError }> {
    const plan = this.plan;
    const target = choice.target;
    // The lane's relay policy, before the repeat's wait and its retry reservation (design v2 §C.5, B7). A repeat
    // can only target a relay that already served an attempt, so a relay without a policy now had it cleared
    // mid-request: never refused, passed by.
    const policy = await env.policy(target);
    if (policy.kind === "pass") {
      if (policy.label === "request_body_limit") {
        this.passRoute(env, target, policy.label);
        return { kind: "stop", stop: "request_body_limit" };
      }
      return { kind: "stop", stop: "no_route" };
    }
    if (policy.kind === "stop") return { kind: "refused", stop: policy.stop, ...(policy.error === undefined ? {} : { error: policy.error }) };
    // A route that took this body before takes it again; one that can never take it is passed over before any wait.
    if (!this.tried.wasSent(target)) {
      const label = await env.admits(target);
      if (label !== null) {
        this.passRoute(env, target, label);
        return { kind: "stop", stop: stopOfSkip(label) };
      }
    }
    const config = plan.retry;
    const waited = waitMs(choice.outcome, this.waits(target.record.operator), config, env.jitter());
    if (!waited.ok) return { kind: "stop", stop: waited.stop };
    if (env.now() + waited.ms >= env.answerDeadline) return { kind: "stop", stop: "deadline" };
    if (!this.view.servesOrdinary(target)) return { kind: "stop", stop: "circuit" };
    if (this.holdsOff(target) !== undefined) return { kind: "stop", stop: "account_block" };
    if (choice.repeat.kind === "second_opinion" && choice.outcome.signature !== undefined && !env.secondOpinion(target, choice.outcome)) return { kind: "stop", stop: "gate" };
    const cost = classCost(choice.outcome.class, config);
    if (cost > 0 && !this.view.budgetAllows(target, cost)) return { kind: "stop", stop: "budget" };
    const reserved = await env.retryTicket(target, choice, waited.ms, cost);
    if (!reserved.ok) return { kind: "stop", stop: reserved.stop, ...(reserved.circuit === true ? { circuit: true as const } : {}) };
    const ticket = reserved.ticket;
    env.backoff(waited.ms);
    this.waited(target.record.operator);
    // A repeat that will not ask for its permit gives its place back at once.
    const giveBack = (stop: Stop): { readonly kind: "stop"; readonly stop: Stop } => {
      env.giveBackTicket(ticket);
      return { kind: "stop", stop };
    };
    if (!(await env.wait(waited.ms))) return giveBack("client_left");
    if (env.clientGone()) return giveBack("client_left");
    if (env.now() >= env.answerDeadline) return giveBack("deadline");
    if (!this.view.servesOrdinary(target)) return giveBack("circuit");
    if (!plan.stream && timeLeftNeededMs(choice.outcome, this.view.latencyP95(target), false, true) > env.deadline - env.now()) return giveBack("time_left");
    const acquired = await env.acquire(target, ticket);
    if (!acquired.ok) {
      // Its circuit, open since the wait began: the server's check after the wait (`serves_ordinary`), which passes
      // nothing over here; the caller passes tier B's route over for it, and a route that failed stalls.
      if (acquired.circuit === true) return { kind: "stop", stop: "circuit" };
      this.passRoute(env, target, acquired.label, acquired.facts);
      return { kind: "stop", stop: stopOfSkip(acquired.label) };
    }
    // The repeat passes its supplier's account-block gate as any attempt does.
    const gate = this.passGate(target, env.note?.bind(env));
    if (!gate.ok) {
      env.giveBack(acquired.acquired);
      return { kind: "stop", stop: "account_block" };
    }
    if (cost > 0 && !env.budgetTake(target, cost)) {
      // Never sent: a re-test lease it took goes back.
      if (gate.lease !== null) env.giveBackRetest(gate.lease);
      env.giveBack(acquired.acquired);
      return { kind: "stop", stop: "budget" };
    }
    return { kind: "acquired", acquired: acquired.acquired, retest: gate.lease, backoffMs: waited.ms };
  }

  /**
   * The gate of `route`'s supplier held an attempt off, for `block` (`hold_off`): the request is steered away from
   * the supplier, whose routes wait for the last resort, and a route met as that last resort is passed over for
   * `account_block`. Otherwise a recovery lease its ranking took goes back.
   */
  private holdOffRoute<A, T>(env: DispatchEnv<A, T>, route: Route, block: AccountBlock, lastResort: boolean): void {
    env.note?.({ kind: "held_off", route, block, lastResort });
    this.holdOff(route, block, lastResort);
    if (lastResort) this.passRoute(env, route, "account_block");
    else env.abandonRecovery(route);
  }

  /** `route` is passed over without an attempt, for `label` (`pass`, with what its permit's acquire said: `facts`), and the record says so. */
  private passRoute<A, T>(env: DispatchEnv<A, T>, route: Route, label: string, facts?: PassFacts): void {
    env.skipped(route, label);
    this.pass(route, label, facts);
  }

  /**
   * `route` left out for its circuit or a rest, which its endpoint shard says (`DispatchEnv.circuitOf`), rather than
   * passed over for a reason the server's ranking would never have reached (it leaves such a route out first,
   * inference.rs `admit`; r30 review: every route's circuit open and one supplier held off answered that supplier's
   * block, not `all_endpoints_in_recovery`). True when it was.
   */
  private async keptOut<A, T>(env: DispatchEnv<A, T>, route: Route): Promise<boolean> {
    if (env.circuitOf === undefined || !(await env.circuitOf(route))) return false;
    this.leaveOutRoute(env, route);
    return true;
  }

  /**
   * `route` is left out for its circuit (`leaveOut`), and the request path hears it (`leftOut`). The request path records
   * a skip for a rest (`resting`) and after a relay decline; an open breaker alone is not recorded.
   */
  private leaveOutRoute<A, T>(env: DispatchEnv<A, T>, route: Route): void {
    env.leftOut?.(route);
    this.leaveOut(route);
  }

  /** The tier of the next attempt, or why none may go (`choose`). */
  choose(): Chosen {
    if (isTerminalFailoverState(this.failover.phase)) {
      return { kind: "stop", stop: this.failover.stop ?? "invariant" };
    }
    if (this.corroboratedForbidden !== null) {
      return { kind: "stop", stop: "class" };
    }
    const plan = this.plan;
    const tried = this.tried;
    const first = tried.attempts === 0;
    if (!canChooseAttempt(this.failover)) return { kind: "stop", stop: "attempts" };
    const last = this.last?.outcome;
    if (!first && tried.followedRefusal) return { kind: "stop", stop: "held_refusal" };
    if (!first && tried.followedWork) return { kind: "stop", stop: "possible_work" };
    // A request that declares a tool its upstream runs goes nowhere once any attempt may have run one, at whichever operator.
    if (!first && plan.scope === "side_effect" && tried.toolMayHaveRun) return { kind: "stop", stop: "side_effect" };
    const otherStop = last === undefined ? null : otherOperator(last, plan.scope, plan.searchOnly);
    if (otherStop === null && this.otherCandidates().some((r) => !this.steered(r))) {
      // Under a customer order its positions decide, whatever the operator: a route of an operator already
      // tried that the order names ahead of every untried operator's goes first, on its own tier's terms.
      // A refusal's one more attempt still goes to another operator first.
      if (plan.order.length > 0 && last !== undefined && !this.refused) {
        const positions = this.otherCandidates()
          .map((r) => plan.position(r))
          .filter((p): p is number => p !== undefined);
        const ahead = positions.length === 0 ? undefined : Math.min(...positions);
        const repeat = this.repeat(null);
        if (repeat.kind === "same_operator" && !repeat.sameRoute) {
          const at = plan.position(repeat.target);
          if (at !== undefined && (ahead === undefined || at < ahead)) return { ...repeat, ordered: true };
        }
      }
      return { kind: "other_operator" };
    }
    // A supplier the request is steered away from takes the attempt only when no other route can: after every
    // other operator's route, and after every repeat at an operator already tried that can go.
    const steeredLeft = otherStop === null && this.otherCandidates().length > 0;
    if (last === undefined) return steeredLeft ? { kind: "steered" } : { kind: "stop", stop: this.noRoute() };
    // Another operator's route passed over since the failure is why none went there, ahead of whatever rules
    // out the operators already tried; unless a repeat that could not go was chosen after it.
    const skip = tried.skipReason();
    const reason = otherStop ?? this.stall ?? (skip === null ? null : stopOfSkip(skip));
    // No repeat at an operator already tried: the last failure's class allows none here.
    if (this.otherOperatorsOnly) return steeredLeft ? { kind: "steered" } : { kind: "stop", stop: reason ?? "class" };
    const chosen = this.repeat(reason);
    return chosen.kind === "stop" && steeredLeft ? { kind: "steered" } : chosen;
  }

  /**
   * Tiers B and C (`repeat`): the next attempt at an operator already tried, each asked again by what its
   * own last failure allows; or why none may go (`reason`, when tier A was ruled out for one). A route of
   * the conversation's issuer goes first; then another route of any operator tried goes before a route
   * that failed: of the operator that failed last, or under a customer order the one it names first. Only
   * with no such route left does a route that failed go again, the latest first.
   */
  repeat(reason: Stop | null): Chosen {
    const plan = this.plan;
    const tried = this.tried;
    let why = reason;
    const operators: string[] = [];
    for (let i = tried.sent.length - 1; i >= 0; i--) {
      const operator = tried.sent[i]!.operator;
      if (this.dialedOperator !== null && operator !== this.dialedOperator) continue;
      if (!operators.includes(operator)) operators.push(operator);
    }
    interface Option {
      readonly target: Route;
      readonly repeat: Repeat;
      readonly outcome: Outcome;
      readonly sameRoute: boolean;
      readonly issuer: boolean;
    }
    const options: Option[] = [];
    for (const operator of operators) {
      // The operator's failed routes, the latest first.
      const failed: { sent: Sent; outcome: Outcome }[] = [];
      for (let i = tried.sent.length - 1; i >= 0; i--) {
        const sent = tried.sent[i]!;
        if (sent.operator === operator && sent.outcome !== null) failed.push({ sent, outcome: sent.outcome });
      }
      const latest = failed[0];
      if (latest === undefined) continue;
      // Declines do not spend `maxAttempts`; what they add beyond it goes to relays not yet asked, never to another
      // route of one that declined. That spends no bound, so it is no stop of its own ("attempts" would skip the wait
      // and the early probe `nextAttempt` still owes a recovering route).
      if (latest.sent.declined && tried.attempts >= plan.retry.maxAttempts) continue;
      const tries = tried.operators.get(operator);
      const repeats = { atOperator: tries?.repeats ?? 0, secondOpinions: tried.secondOpinions };
      const allowed = (outcome: Outcome) => sameOperator(outcome, plan.scope, plan.retry, plan.clientRetrying, repeats);
      const decided = allowed(latest.outcome);
      if (!decided.ok) {
        why ??= decided.stop;
        continue;
      }
      // Tier B: another of its routes, by the customer's order when there is one (routes it did not name
      // behind the named ones), then the issuer's first, else in the plan's ranked order (the plan holds every
      // route; a route whose breaker is open refuses at its shard). The server sorts by the issuer, then
      // again, stably, by the order: the order decides, the issuer among equals.
      const untried = this.eligible().filter((r) => r.record.operator === operator && tried.untried(r) && this.view.quotable(r));
      if (untried.length > 0) {
        // As ranking orders them now (a route it leaves out is not among them), the issuer's first; under a
        // customer's order, by its positions (routes it did not name behind the named ones): stable sorts.
        const rank = new Map(this.view.rankRepeats(untried).map((r, i) => [r.record.endpointId, i]));
        const ranked = untried
          .filter((r) => rank.has(r.record.endpointId))
          .sort((a, b) => {
            if (plan.order.length > 0) {
              const position = (plan.position(a) ?? Number.MAX_SAFE_INTEGER) - (plan.position(b) ?? Number.MAX_SAFE_INTEGER);
              if (position !== 0) return position;
            }
            const issuer = Number(!plan.issued(a)) - Number(!plan.issued(b));
            if (issuer !== 0) return issuer;
            return rank.get(a.record.endpointId)! - rank.get(b.record.endpointId)!;
          });
        const target = ranked[0];
        if (target !== undefined) options.push({ target, repeat: decided.repeat, outcome: latest.outcome, sameRoute: false, issuer: plan.issued(target) });
      }
      // Tier C: the latest route that failed there whose own failure allows a repeat; not one whose failure
      // followed tool-call ids it cannot be expected to know, which a repeat would send again, nor one whose
      // repeat could not go since the last failure (`stalled`). A route left out so hides no earlier one: that
      // route's repeat goes as it would without the later route (release 4 round 3, 22a1554d5). At an account
      // pool, never one passed over since its failure (F2 D30: a lane relay's scheduler answered "no account" is
      // a terminal pass of that route for this request); when every route that failed there was, nothing is
      // left. Elsewhere a route passed over after its failure (full at its repeat) is asked again after a later
      // failure, as the server asks it.
      //
      // F2 D124': a credential failure is the route's own (`{ordinary, sameRoute: false}`), except at an
      // account pool, where it is one account's: there the route takes the one same-route repeat the
      // rule's other checks still allow (`allowed` ran first: the scope, `x-should-retry: false`, the
      // client's own retry, the operator's repeat cap, a stated delay too long), and the relay's pick
      // leaves the failed account out (`previous`). Not when the pool already answered no account in
      // this request (another route of the relay asking the same pool, tier B above): that repeat would
      // pay a second wait, budget take and pick for the same answer. A route fault stays the route's.
      // With no pool this is the server's tier C (`Dispatcher::repeat`, inference.rs).
      let vouched = false;
      let passedOnly = true;
      for (const own of failed) {
        if (own.sent.unvouched) continue;
        vouched = true;
        // A route that declined the request (rule 1 of the relay integration standard) or returned a non-transient
        // pre-dial refusal (including relay 401/403/407 or request-refusal 4xx) is not asked it again within this
        // request: with nothing else left, the request stops at once (`no_route`).
        if (own.sent.declined || own.sent.skipSameRoute) continue;
        const id = own.sent.route.record.endpointId;
        if (tried.passed.has(id) && plan.accountPool(own.sent.route) !== null) continue;
        passedOnly = false;
        if (this.stalled.has(id)) continue;
        const ownDecided = allowed(own.outcome);
        const pool = own.outcome.class === "credential" ? plan.accountPool(own.sent.route) : null;
        const pooled = pool !== null && !this.dryPools.has(pool);
        if (!ownDecided.ok) why ??= ownDecided.stop;
        else if (ownDecided.repeat.kind === "ordinary" && !ownDecided.repeat.sameRoute && !pooled) why ??= "no_route";
        else {
          // The pool's repeat is a same-route one, as the rule would have named it for the route.
          const repeat: Repeat = pooled && ownDecided.repeat.kind === "ordinary" ? { kind: "ordinary", sameRoute: true } : ownDecided.repeat;
          options.push({ target: own.sent.route, repeat, outcome: own.outcome, sameRoute: true, issuer: plan.issued(own.sent.route) });
          break;
        }
      }
      if (!vouched) why ??= "unvouched_tool_ids";
      else if (passedOnly) why ??= "no_route";
    }
    // The first of equals: the operator that failed last, among routes the order names alike or not at all.
    const ordered = plan.order.length > 0;
    const key = (o: Option): [number, number, number] => [Number(!o.issuer), Number(o.sameRoute), (ordered && !o.sameRoute ? plan.position(o.target) : undefined) ?? Number.MAX_SAFE_INTEGER];
    let chosen: Option | undefined;
    for (const option of options) {
      if (chosen === undefined) {
        chosen = option;
        continue;
      }
      const [a, b] = [key(option), key(chosen)];
      if (a[0] < b[0] || (a[0] === b[0] && (a[1] < b[1] || (a[1] === b[1] && a[2] < b[2])))) chosen = option;
    }
    if (chosen === undefined) return { kind: "stop", stop: why ?? this.noRoute() };
    return { kind: "same_operator", target: chosen.target, repeat: chosen.repeat, sameRoute: chosen.sameRoute, outcome: chosen.outcome, ordered: false };
  }

  /** Why nothing is left to send to (`no_route`). */
  noRoute(): Stop {
    const skip = this.tried.skipReason();
    return skip === null ? "no_route" : stopOfSkip(skip);
  }

  /** Settles an idle early probe or an in-flight/prepared attempt being passed over without `unsend`. */
  private settlePassedIfInFlight(): void {
    if (this.failover.phase === "probing" && !this.failover.inFlight) {
      this.abandonEarlyProbe();
    } else if (this.failover.inFlight || this.failover.beforeGoing !== null) {
      const settled = reduceFailover(this.failover, { kind: "settle_passed" });
      if (settled.accepted) {
        this.failover = settled.state;
      } else {
        this.reportInvariantViolation("settle_passed", settled.reason ?? "rejected");
        this.failover = { ...this.failover, inFlight: false, gated: false, earlyProbeEndpoint: null, beforeGoing: null };
      }
    }
  }

  /**
   * `route` is passed over without an attempt, for `label` (`pass`): why no attempt follows from here, rather than a
   * repeat that could not go before it. `facts` says whether its permit was
   * still being borrowed and at which shard: before any attempt was sent, a cold pass (@gray/errors
   * `isColdPass`) is kept for `coldPass`. The server's permits are in-process, so its passes never borrow
   * (retry.rs `Dispatcher::pass`), and a plan passed without facts is the server's.
   */
  pass(route: Route, label: string, facts: PassFacts = { borrowing: false, shard: null }): void {
    this.settlePassedIfInFlight();
    this.tried.passed.add(route.record.endpointId);
    if (label === "capacity") {
      this.tried.capacityPassed.add(route.record.endpointId);
      if (facts.why === "busy" && !facts.borrowing && facts.retryAfterMs == null) this.tried.busyPassed.add(route.record.endpointId);
    }
    if (label === BEDROCK_REQUEST_UNSUPPORTED) {
      this.tried.bedrockUnsupportedPassed.add(route.record.endpointId);
      if (this.tried.bedrockUnsupportedParam === null && facts.param !== undefined) this.tried.bedrockUnsupportedParam = facts.param;
    }
    const pool = this.plan.accountPool(route);
    // D30's label family: the pool's scheduler had no account to give (D111(d) appends the cause).
    if (pool !== null && label.startsWith("lane_account_unavailable")) this.dryPools.add(pool);
    this.tried.skipped(label, pool);
    if (!this.hasNonDeclinedAttempt() && isColdPass(label, facts.borrowing)) this.tried.coldPasses.push({ route, shard: facts.shard, why: facts.why ?? label, elsewhere: facts.elsewhere === true });
    this.stall = null;
    this.replacedSent = null;
  }

  /**
   * `route`'s circuit refused it where the server's ranking leaves such a route out before it is chosen: the plan and
   * a re-rank (`rerank`) for a first attempt and tier A, the routes a repeat may go to for tier B (`rank_repeats`).
   * The request path's isolate does not know circuits (its endpoint shard does), so it learns this where it acquires.
   * The route is not offered again within the request (`passed`), as the server's `rerank` leaves its left-out routes;
   * it gives no reason ahead of another route passed over (`Tried.circuitPassed`), and a repeat that could not go
   * before it stays why nothing more goes (`stall`): the server's ranking never chose it, so no `pass` came after.
   */
  leaveOut(route: Route): void {
    this.settlePassedIfInFlight();
    this.tried.passed.add(route.record.endpointId);
    this.tried.circuitPassed = true;
    this.replacedSent = null;
  }

  /**
   * The earliest cold pass still standing before any attempt was sent: the best-ranked route a cold path
   * passed over, whose borrow has had the most time. `choose` stops only once tier A has passed every
   * route of every operator, so asking it again comes after every other operator. Null once an attempt
   * was sent, or when no pass was cold (always on the server's plan). Whether the request asks it again
   * is the request path's call (`coldRepeat`: @gray/errors `coldRepeatAllowed`, once per request).
   */
  /**
   * Whether an endpoint shard was among the passes before any attempt that did not give its permit because it had not
   * heard from its root (a cold pass at a shard, not a lost lane pick): the request then ends with no route because Gray's
   * own objects did not answer, which the server, whose permits are in-process, never does. Its 503 says when to try
   * again (`noRouteRetryAfter`).
   */
  shardsUnanswered(): boolean {
    return this.tried.attempts === 0 && this.tried.coldPasses.some((c) => c.shard !== null);
  }

  /**
   * Whether at least one candidate route was passed over for permit saturation (`label === "capacity"`) before any
   * attempt was sent (`noRouteRetryAfter`). Non-capacity skips (`route_inactive`, `price_above_bound`,
   * `relay_decline_rest`, lane policy/account/stack skips) leave this false.
   */
  permitSaturated(): boolean {
    return this.tried.attempts === 0 && this.tried.capacityPassed.size > 0;
  }

  /**
   * True when EVERY candidate route in `bandEndpointIds` was rejected strictly for non-cold permit `"busy"`
   * with `retryAfterMs == null` (excluding root-rebuild faults), with zero attempts sent (neither vendor dials
   * nor pre-dial relay declines), zero resting/open-circuit rejections, zero cold-borrowing or unanswered shard
   * passes, and zero other non-busy skips.
   */
  allBandCandidatesBusy(bandEndpointIds: ReadonlySet<string>): boolean {
    const t = this.tried;
    if (bandEndpointIds.size === 0) return false;
    if (t.attempts !== 0 || t.sent.length !== 0 || this.hasNonDeclinedAttempt()) return false;
    if (
      t.circuitPassed ||
      t.coldPasses.length > 0 ||
      t.quotePassed ||
      t.attestedRefusedPassed ||
      t.otherPassed ||
      t.bedrockUnsupportedPassed.size > 0
    ) {
      return false;
    }
    if (t.busyPassed.size !== bandEndpointIds.size || t.passed.size !== bandEndpointIds.size) return false;
    for (const id of bandEndpointIds) {
      if (!t.busyPassed.has(id)) return false;
    }
    return true;
  }

  /**
   * Whether, before any attempt was sent, every route passed over was passed for its quote (`QUOTE_SKIPS`): withdrawn,
   * or priced above the request's admitted bound, with no route full, resting, left out for its circuit, refused for
   * attestation, or at a shard that did not answer. The request is then told the price changed (`noRouteError`), not
   * that providers are full.
   */
  quoteChangedOnly(): boolean {
    const t = this.tried;
    return t.attempts === 0 && t.quotePassed && !t.attestedRefusedPassed && !t.otherPassed && t.capacityPassed.size === 0 && t.bedrockUnsupportedPassed.size === 0 && !t.circuitPassed && !this.shardsUnanswered();
  }

  /**
   * Whether, before any attempt was sent, every route passed over was an attested external upstream refused before
   * dialing (`ATTESTED_REFUSAL_SKIPS`), with no route full, resting, left out for its circuit, passed for its quote,
   * or at a shard that did not answer. The request is then told `503 attested_upstream_unavailable` (`noRouteError`),
   * not `provider_at_capacity`.
   */
  attestedRefusedOnly(): boolean {
    const t = this.tried;
    return t.attempts === 0 && t.attestedRefusedPassed && !t.quotePassed && !t.otherPassed && t.capacityPassed.size === 0 && t.bedrockUnsupportedPassed.size === 0 && !t.circuitPassed && !this.shardsUnanswered();
  }

  /**
   * The refused parameter JSON pointer when, before any attempt was sent, every route passed over was refused by the
   * Amazon Bedrock Converse encoder (`bedrock_request_unsupported`), with no route passed for capacity, quote, circuit,
   * account block, body limit, lane policy, or other availability reasons (`noRouteError`). `null` otherwise.
   */
  bedrockUnsupportedParam(): string | null {
    const t = this.tried;
    if (
      t.attempts !== 0 ||
      t.sent.length !== 0 ||
      t.bedrockUnsupportedPassed.size === 0 ||
      t.bedrockUnsupportedPassed.size !== t.passed.size ||
      t.quotePassed ||
      t.attestedRefusedPassed ||
      t.otherPassed ||
      t.capacityPassed.size > 0 ||
      t.circuitPassed ||
      this.shardsUnanswered()
    ) {
      return null;
    }
    return t.bedrockUnsupportedParam ?? "";
  }

  coldPass(): ColdPass | null {
    const tried = this.tried;
    if (this.hasNonDeclinedAttempt() || attemptsSpent(this.failover)) return null;
    return (
      tried.coldPasses.find(
        (c) =>
          this.eligible().includes(c.route) &&
          tried.passed.has(c.route.record.endpointId) &&
          (tried.attempts === 0 || (this.allowsOtherOperators() && !tried.operatorTried(c.route.record.operator))),
      ) ?? null
    );
  }

  /**
   * `cold`'s pass is undone for its one repeat (F2 D131). Nothing was sent, so the route is a tier A
   * candidate again and its next attempt is the request's first. Its pool is not dry any more: a lost
   * pick is no answer (D124'), and the repeat's own pick says what the pool has (`pass` marks it again
   * when it finds no account). The pass stays on the request's record (`routing_skipped`) and stays the
   * reason the client is told until the repeat sends or is passed over itself.
   */
  repeatPass(cold: ColdPass): void {
    this.tried.passed.delete(cold.route.record.endpointId);
    this.tried.capacityPassed.delete(cold.route.record.endpointId);
    this.tried.busyPassed.delete(cold.route.record.endpointId);
    const at = this.tried.coldPasses.indexOf(cold);
    if (at !== -1) this.tried.coldPasses.splice(at, 1);
    const pool = this.plan.accountPool(cold.route);
    if (pool !== null) this.dryPools.delete(pool);
  }

  /**
   * F2 D124', D124'': the route `lastSkip` names asks an account pool where an account of this request
   * failed with a credential failure: the pass found no other account where an account had failed (the
   * pool's repeat, or another route of the relay asking the same pool), whether that pool's failure was
   * the last one or an earlier one (X 401, Y 401, no account at Y and then at X); not at a relay or pool
   * that only answered a 5xx or 429, or that no attempt reached. Read only by the lane's terminal rule
   * (`InferenceRun.stopError`).
   */
  passedAtFailedPool(): boolean {
    return this.tried.lastSkipPool !== null && this.credentialPools.has(this.tried.lastSkipPool);
  }

  /** The waits made before repeats at `operator`, which its backoff counts. */
  waits(operator: string): number {
    return this.tried.operators.get(operator)?.waits ?? 0;
  }

  /** A wait before a repeat at `operator` starts. */
  waited(operator: string): void {
    this.tried.tries(operator).waits += 1;
  }

  /**
   * The attempt chosen as `next` is about to go (`going`): whether it follows a refusal, or for a request that
   * must prove no work was done a failure that may have done work, as the next choice reads it (and its bound,
   * `followsTimeout`); a refusal held for it is followed. Again by `sent`, which preserves the pre-going snapshot.
   */
  going(next: Next): void {
    const afterRefusal = this.refused;
    const afterPossibleWork = this.plan.scope === "no_work_proven" && this.last !== null && possibleWork(this.last.outcome);
    const res = reduceFailover(this.failover, {
      kind: "prepare_dial",
      next,
      afterRefusal,
      afterPossibleWork,
    });
    if (res.accepted) {
      this.failover = res.state;
    } else {
      this.reportInvariantViolation("prepare_dial", res.reason ?? "rejected");
      this.failover = {
        ...this.failover,
        followedRefusal: afterRefusal,
        followedWork: afterPossibleWork,
        current: next,
        gated: next === "second_opinion",
        heldFollowed: this.failover.heldRefusalActive ? true : this.failover.heldFollowed,
        heldSameOperator: this.failover.heldRefusalActive ? next !== "other_operator" : this.failover.heldSameOperator,
      };
    }
    if (this.held !== null) {
      this.held.followed = this.failover.heldFollowed;
      this.held.sameOperator = this.failover.heldSameOperator;
    }
  }

  /**
   * An attempt goes to `route`, chosen as `next` (`sent`): it follows a refusal, or for a request that
   * must prove no work was done a failure that may have done work, when the last failure was one.
   */
  sent(route: Route, next: Next): void {
    const afterRefusal = this.refused;
    const afterPossibleWork = this.plan.scope === "no_work_proven" && this.last !== null && possibleWork(this.last.outcome);
    const res = reduceFailover(this.failover, {
      kind: "dispatch_attempt",
      next,
      afterRefusal,
      afterPossibleWork,
    });
    if (res.accepted) {
      this.failover = res.state;
    } else {
      this.reportInvariantViolation("dispatch_attempt", res.reason ?? "rejected");
      this.failover = {
        ...this.failover,
        inFlight: true,
        attempts: this.failover.attempts + 1,
        followedRefusal: afterRefusal,
        followedWork: afterPossibleWork,
        current: next,
        gated: next === "second_opinion",
        heldFollowed: this.failover.heldRefusalActive ? true : this.failover.heldFollowed,
        heldSameOperator: this.failover.heldRefusalActive ? next !== "other_operator" : this.failover.heldSameOperator,
      };
    }
    if (this.held !== null) {
      this.held.followed = this.failover.heldFollowed;
      this.held.sameOperator = this.failover.heldSameOperator;
    }
    const tried = this.tried;
    const operator = route.record.operator;
    const at = tried.sent.findIndex((s) => s.route.record.endpointId === route.record.endpointId);
    if (at !== -1) {
      this.replacedSent = { endpointId: route.record.endpointId, index: at, entry: tried.sent[at]! };
      tried.sent.splice(at, 1);
    } else {
      this.replacedSent = null;
    }
    tried.sent.push({ route, operator, outcome: null, unvouched: false, declined: false, skipSameRoute: false });
    const tries = tried.tries(operator);
    if (next === "same_operator" || next === "same_route") tries.repeats += 1;
    else if (next === "second_opinion") {
      tries.repeats += 1;
      tried.secondOpinions += 1;
    }
  }

  /**
   * Undoes the in-flight `going` + `sent` for `route` when local pre-send validation refuses the dialect without
   * dialing upstream (e.g. Bedrock `dialect_refused`, PR #3115): restores the pre-going failover snapshot cleanly
   * so a held refusal's follow-up retry budget is never spent on an unsent route.
   */
  unsend(route: Route, next: Next): void {
    const res = reduceFailover(this.failover, { kind: "unsend_attempt" });
    const tried = this.tried;
    const at = tried.sent.findIndex((s) => s.route.record.endpointId === route.record.endpointId && s.outcome === null);
    if (res.accepted) {
      this.failover = res.state;
    } else {
      this.reportInvariantViolation("unsend_attempt", res.reason ?? "rejected");
      const snap = this.failover.beforeGoing;
      this.failover = {
        ...this.failover,
        attempts: at !== -1 ? Math.max(0, this.failover.attempts - 1) : this.failover.attempts,
        inFlight: false,
        ...(snap === null
          ? {}
          : {
              followedRefusal: snap.followedRefusal,
              followedWork: snap.followedWork,
              current: snap.current,
              gated: snap.gated,
              heldFollowed: snap.heldFollowed,
              heldSameOperator: snap.heldSameOperator,
            }),
        beforeGoing: null,
      };
    }
    if (this.held !== null) {
      this.held.followed = this.failover.heldFollowed;
      this.held.sameOperator = this.failover.heldSameOperator;
    }
    if (at !== -1) {
      tried.sent.splice(at, 1);
      if (this.replacedSent !== null && this.replacedSent.endpointId === route.record.endpointId) {
        tried.sent.splice(Math.min(this.replacedSent.index, tried.sent.length), 0, this.replacedSent.entry);
      }
      const tries = tried.operators.get(route.record.operator);
      if (tries !== undefined) {
        if (next === "same_operator" || next === "same_route") tries.repeats = Math.max(0, tries.repeats - 1);
        else if (next === "second_opinion") {
          tries.repeats = Math.max(0, tries.repeats - 1);
          tried.secondOpinions = Math.max(0, tried.secondOpinions - 1);
        }
      }
    }
    this.replacedSent = null;
  }

  /**
   * The attempt at `route` failed with `outcome` (`fail`): what the client is told if nothing gets past it
   * is `error`. `unvouched`: the attempt sent tool-call ids its route cannot be expected to know.
   * `answered`: the attempt's answer was the upstream's as its own API allows (tool arguments the client's
   * protocol cannot carry), no failure of its route; so is any attempt whose `code` @gray/endpoint `answeredFailure`
   * names (Gray's own failure to account for the answer's tool-call ids). `code` names the failure for the record. `held`
   * describes the attempt in case its refusal is held. Returns how its permit goes back.
   */
  fail(
    route: Route,
    outcome: Outcome,
    error: ApiError,
    o: {
      readonly unvouched: boolean;
      readonly code: string;
      readonly answered?: boolean;
      readonly attempt: number;
      readonly permit: PermitToken;
      readonly retry: boolean;
      /** The attempt ended while its request still waited in the gateway (its connection, its body's): the route never got it. */
      readonly unsent?: boolean;
      /**
       * A confidential lane relay declined the request before any vendor call, as egress's record shows
       * (docs/relay-integration-standard.en.md rule 1): its software does not take it, which is no failure of its route.
       */
      readonly declined?: boolean;
      /**
       * Relative wait (ms >= 1) from egress when a `relay_declined` attempt was caused by pacing or rate-limit cooling:
       * releases the permit as `relay_pacing_declined` (excluded from `decline-rest`) and lets `lastError()` return 429
       * with the minimum `Retry-After` when every failed attempt was vendor-throttled or pacing-declined.
       */
      readonly pacingRetryAfterMs?: number;
      /**
       * A confidential lane relay refused this request itself before any vendor call, naming no wait: its decline in the
       * 503 `relay_declined` form without a pacing wait, or its own request-refusal 4xx (`400`, `404`, `413`, `422` on
       * `relay_error_status`, released `unsent`). The route is not asked it again within the request (tier C), and when
       * every route refused it so the client gets `422 request_refused_by_routes` (`refusedByEveryRoute`). The caller
       * decides: a decline whose form is unknown, the 429 `stack_account_cooling` form, relay auth/config refusals
       * (`401`, `403`, `407`), and transient 4xx (`408`, `425`, `429`) are not.
       */
      readonly refusedPreDial?: boolean;
      /**
       * Do not repeat this route within the current request (tier C) without counting it as a request refusal: used
       * for non-transient pre-dial relay errors that refuse Gray rather than the request (such as relay `401`, `403`,
       * `407`), so the route is skipped for this request while the answer stays retryable (`502 upstream_unavailable`).
       */
      readonly skipSameRoute?: boolean;
      /**
       * A confidential lane relay declined while egress held every account of the route for the model
       * (`end.decline_held`): what the client is told for the model held (503 `upstream_model_unavailable`) when every
       * route that could take the request was held so (`heldByEveryRoute`). Not a refusal of the request.
       */
      readonly heldAnswer?: ApiError;
      /**
       * What the client is told for the model unavailable (503 `upstream_model_unavailable`) when this attempt is a bare
       * pre-dial decline (`refusedPreDial` with `declined`, no pacing wait) and every route that could take the request
       * declined or was held so (`unavailableAtEveryRoute`). The dispatcher takes it only for such a decline.
       */
      readonly declineAnswer?: ApiError;
      /**
       * A stack relay's account fault the breaker does not count (`@gray/routing` `accountFaultCounted`): its last vendor
       * call went through its account's proxy and was reset before any answer while another account of the route was
       * free (`end.account_fault`). Still the relay's failure for this request in every other way (its class, the
       * client's error, no other route); its permit goes back not counted (`gray_error`, as Gray's own end of an attempt
       * that decides nothing about the route), so neither the route's breaker, its recovery nor its ranking counts it.
       */
      readonly accountFault?: boolean;
    },
  ): AttemptEnd {
    const cls = outcome.class;
    const pacing = o.declined === true && o.pacingRetryAfterMs !== undefined;
    const tried = this.tried;
    const disposition = outcome.restoredTooLarge ? "request" : classDisposition(cls, outcome.status, outcome.serverCode);
    // A relay that checks the tool-call ids fails the request whoever serves it: such a failure is not held against the route.
    const unvouched = (cls === "server_error" || cls === "route_fault" || cls === "refusal" || cls === "final_refusal") && !outcome.blamesRoute && o.unvouched;
    // A Cloudflare edge/WAF block before reaching the origin is not a refusal of the request's content: it must not
    // enter `this.held` or set `followedRefusal` (which caps failover to a single subsequent attempt).
    const edgeBlocked = outcome.edgeBlocked === true;
    this.refused = isRefusal(cls) && !unvouched && !edgeBlocked;
    // An account block after another operator's failure that a later try can get past: that failure is what
    // the client is told if nothing gets past the block, nor past the blocks right after it, unless one is that
    // operator's own. Whether it is one was read when it was classified.
    const operator = route.record.operator;
    if (outcome.accountBlock !== undefined && this.lastPassable) {
      this.failedBeforeBlock =
        this.lastOperator !== null && this.lastOperator !== operator && this.last !== null ? { outcome: this.last.outcome, error: this.last.error, counted: tried.classes.length, operator: this.lastOperator } : null;
    } else if (outcome.accountBlock !== undefined) {
      if (this.failedBeforeBlock !== null && this.failedBeforeBlock.operator === operator) this.failedBeforeBlock = null;
    } else {
      this.failedBeforeBlock = null;
    }
    this.lastOperator = operator;
    this.lastPassable =
      !unvouched && !outcome.restoredTooLarge && (cls === "timeout" || cls === "server_error" || cls === "transport" || cls === "throttled" || cls === "connect" || cls === "answer_defect" || cls === "no_image");
    // A second opinion refused again pauses its gate (an account block included); one that failed on the provider's account changes nothing there.
    const refusedAgain = this.failover.gated && this.refused;
    this.replacedSent = null;
    tried.classes.push(cls);
    const attemptFailure: ExhaustedAttemptFailure =
      cls === "throttled"
        ? outcome.retryAfterMs === undefined
          ? { kind: "vendor_throttled" }
          : { kind: "vendor_throttled", retryAfterMs: outcome.retryAfterMs }
        : pacing
          ? { kind: "pacing_declined", retryAfterMs: o.pacingRetryAfterMs! }
          : { kind: "other" };
    tried.failures.push(attemptFailure);
    tried.preDialRefusals.push(o.refusedPreDial === true && !pacing && cls !== "throttled");
    tried.heldAnswers.push(o.heldAnswer !== undefined && !pacing && cls !== "throttled" ? o.heldAnswer : null);
    const preDialDecline = o.refusedPreDial === true && o.declined === true && !pacing && cls !== "throttled";
    tried.preDialDeclines.push(preDialDecline);
    tried.unavailableAnswers.push(tried.heldAnswers.at(-1) ?? (preDialDecline ? (o.declineAnswer ?? null) : null));
    tried.declines.push(o.declined === true);
    if (o.unsent !== true) tried.toolMayHaveRun ||= toolMayHaveRun(outcome, this.plan.searchOnly === true);
    tried.lastSkip = null;
    tried.lastSkipPool = null;
    tried.circuitPassed = false;
    tried.capacityPassed.clear();
    tried.busyPassed.clear();
    tried.bedrockUnsupportedPassed.clear();
    tried.bedrockUnsupportedParam = null;
    tried.quotePassed = false;
    tried.attestedRefusedPassed = false;
    tried.otherPassed = false;
    this.replacedSent = null;
    this.stalled.clear();
    this.stall = null;
    let end: AttemptEnd;
    let heldCreated = false;
    if (o.unsent === true) {
      // Gray's own wait, not the route's: neither its breaker nor its capacity counts it, and a probe's lease goes back as never sent.
      end = { outcome: { kind: "not_counted", reason: o.permit.probeId !== null ? "not_dispatched" : "gray_error" } };
    } else if (o.declined === true) {
      // The relay's own choice not to serve the request, before any vendor call: neither its breaker, its recovery nor its
      // ranking counts it (no sample, neither a success nor a failure), and the next route goes as after a connection failure.
      // Pacing/rate-limit declines release as `relay_pacing_declined` so they never trip `decline-rest`.
      end = { outcome: { kind: "not_counted", reason: pacing ? "relay_pacing_declined" : "relay_declined" } };
    } else if (o.accountFault === true) {
      end = { outcome: { kind: "not_counted", reason: "gray_error" } };
    } else if (unvouched) {
      end = { outcome: { kind: "not_counted", reason: "unvouched_tool_ids" } };
    } else if (outcome.restoredTooLarge) {
      end = { outcome: { kind: "not_counted", reason: "restored_too_large" } };
    } else if (cls === "no_image") {
      // Nothing is wrong with the route, whose next draw may well draw one: not in its breaker or capacity.
      const again = tried.noImage.has(route.record.endpointId);
      tried.noImage.add(route.record.endpointId);
      end = { outcome: { kind: "not_counted", reason: "no_image" }, ...(again ? { noImageAgain: true } : {}) };
    } else if (edgeBlocked) {
      // A Cloudflare edge/WAF block never reached the origin: never counts against the route's breaker or health,
      // never enters `this.held` / `followedRefusal`, and fails over freely across remaining operators.
      end = { outcome: { kind: "not_counted", reason: "request_refused" } };
    } else if (this.refused) {
      // Held: neither for nor against the route unless a later attempt serves the request. A refusal held
      // before it is dropped: refused twice, the request was at fault, and neither route is held to it.
      const probe = o.permit.probeId !== null && o.permit.trial !== true;
      this.held = { operator: route.record.operator, route, attempt: o.attempt, permit: o.permit, retry: o.retry, refusal: error, sameOperator: false, block: outcome.accountBlock, followed: false, probe };
      heldCreated = true;
      end = { outcome: { kind: "not_counted", reason: "request_refused" }, refusal: refusalClass(cls), ...(refusedAgain ? { refusedAgain: true } : {}), ...(probe ? { deferred: true } : {}) };
    } else if (this.plan.corroborateAmbiguousForbidden === true && outcome.ambiguousForbiddenSignature !== undefined) {
      const sig = outcome.ambiguousForbiddenSignature;
      const corroboratedBy = this.ambiguousForbiddens.find((h) => h.signature === sig && independentSuppliers(h.route, route));
      if (corroboratedBy !== undefined) {
        this.corroboratedForbidden = { signature: sig, firstRoute: corroboratedBy.route, secondRoute: route };
        end = { outcome: { kind: "not_counted", reason: "request_refused" }, corroboratedForbidden: true };
      } else {
        // Release ordinary permits immediately as not_counted so the refused supplier's concurrency slot is free
        // during failover; only defer a recovery probe's permit (matching `settleHeld`), and record late failures
        // via `notePermit` if no second independent supplier corroborates.
        const probe = o.permit.probeId !== null && o.permit.trial !== true;
        this.ambiguousForbiddens.push({ route, attempt: o.attempt, permit: o.permit, retry: o.retry, signature: sig, code: o.code, outcome });
        end = { outcome: { kind: "not_counted", reason: "request_refused" }, ...(probe ? { deferred: true } : {}), ambiguousForbiddenHeld: true, blamesRoute: true };
      }
    } else {
      const answered = o.answered === true || answeredFailure(o.code);
      end = { outcome: countedOutcome(cls, o.code, answered), ...(answered ? { answered: true } : { failure: countedFailure(cls, o.code) }), ...(outcome.blamesRoute ? { blamesRoute: true } : {}) };
    }
    const sent = tried.sent.find((s) => s.route.record.endpointId === route.record.endpointId);
    if (sent !== undefined) {
      sent.outcome = outcome;
      sent.unvouched = unvouched;
      sent.declined = o.declined === true;
      sent.skipSameRoute = o.skipSameRoute === true || o.refusedPreDial === true;
    }
    const failEvent: FailoverEvent = o.declined === true ? { kind: "record_decline" } : { kind: "record_vendor_failure", heldRefusal: heldCreated };
    const reduced = reduceFailover(this.failover, failEvent);
    if (reduced.accepted) {
      this.failover = reduced.state;
    } else {
      this.reportInvariantViolation(failEvent.kind, reduced.reason ?? "rejected");
      this.failover = {
        ...this.failover,
        declinedAttempts: o.declined === true ? this.failover.declinedAttempts + 1 : this.failover.declinedAttempts,
        vendorAttempts: o.declined === true ? this.failover.vendorAttempts : this.failover.vendorAttempts + 1,
        inFlight: false,
        gated: false,
        heldRefusalActive: heldCreated ? true : this.failover.heldRefusalActive,
        heldFollowed: heldCreated ? false : this.failover.heldFollowed,
        heldSameOperator: heldCreated ? false : this.failover.heldSameOperator,
        earlyProbeEndpoint: null,
        beforeGoing: null,
      };
    }
    this.last = { outcome, error };
    const dialed = o.unsent !== true && o.declined !== true && cls !== "connect";
    // A refused key or a rate limit proves no work was done and says nothing of the request: the next operator may take it.
    // A refusal may be of the state itself, which another operator's account need not read either: it locks, so the state
    // goes to no further operator.
    const lock = this.plan.lockOperatorOnDial ?? null;
    if (lock !== null && dialed && this.dialedOperator === null) {
      if (lock === "always" || possibleWork(outcome) || (isRefusal(cls) && outcome.edgeBlocked !== true)) {
        this.dialedOperator = operator;
        if (isRefusal(cls) && this.failedUnlocked !== null && this.failedUnlocked.operator !== operator) this.failedBeforeMove = this.failedUnlocked;
      } else {
        this.failedUnlocked = { outcome, error, counted: tried.classes.length, operator };
      }
    }
    const pool = this.plan.accountPool(route);
    if (cls === "credential" && pool !== null) this.credentialPools.add(pool);
    return disposition === undefined ? end : { ...end, disposition };
  }

  /**
   * The held refusal, settled: `served` when the attempt after it served the request (the refusal was its
   * route's own), else dropped. Returns it, or null when none was held.
   */
  settleHeld(): HeldRefusal | null {
    const held = this.held;
    this.held = null;
    return held;
  }

  /**
   * Drains held ambiguous 403 attempts: only those matching `signature` when provided (corroboration drop), or every
   * remaining held entry when omitted (settlement on commit or request end).
   */
  takeAmbiguousForbiddens(signature?: string): HeldAmbiguousForbidden[] {
    if (this.ambiguousForbiddens.length === 0) return [];
    if (signature === undefined) return this.ambiguousForbiddens.splice(0, this.ambiguousForbiddens.length);
    const matched: HeldAmbiguousForbidden[] = [];
    for (let i = this.ambiguousForbiddens.length - 1; i >= 0; i -= 1) {
      if (this.ambiguousForbiddens[i]!.signature === signature) {
        matched.push(this.ambiguousForbiddens[i]!);
        this.ambiguousForbiddens.splice(i, 1);
      }
    }
    matched.reverse();
    return matched;
  }

  /** The answer of the attempt in flight committed: it is served, and no other attempt follows (`commit`). */
  commit(): void {
    this.replacedSent = null;
    const res = reduceFailover(this.failover, { kind: "commit_served" });
    if (res.accepted) {
      this.failover = res.state;
    } else {
      this.reportInvariantViolation("commit_served", res.reason ?? "rejected");
      this.failover = { ...this.failover, inFlight: false, gated: false, earlyProbeEndpoint: null, beforeGoing: null };
    }
  }

  /** No further attempt goes, for `stop` (`stop`): the dispatcher gives up. */
  stop(stop: Stop): void {
    this.replacedSent = null;
    const res = reduceFailover(this.failover, { kind: "stop_refused", stop });
    if (res.accepted) {
      this.failover = res.state;
    } else {
      this.reportInvariantViolation("stop_refused", res.reason ?? "rejected");
      this.failover = { ...this.failover, stop, inFlight: false, gated: false, earlyProbeEndpoint: null, beforeGoing: null };
    }
  }

  /**
   * Whether a route of an operator not yet tried could still have been sent the request (`sendable_elsewhere`):
   * one not passed over (full, quoted above the bound, too small for the body, held off by a block on its
   * supplier's account ...), quotable, and whose supplier no block holds off now, the re-test lease `own` of
   * the request's attempt in flight counted as given back. Only then may sending the request again reach another
   * provider, and an upstream's `x-should-retry: false` is not passed on.
   */
  sendableElsewhere(own: BlockLease | null = null): boolean {
    return this.allowsOtherOperators() && this.eligible().some((r) => !this.tried.operatorTried(r.record.operator) && this.tried.untried(r) && this.view.quotable(r) && this.holdsOff(r, { own, at: null }) === undefined);
  }

  /**
   * The client's error once no attempt gets past the last failure (`stop`, before `fail_request`): a block on
   * the supplier's account is its own error, unless it and the blocks right before it followed another
   * operator's failure that a later try can get past, and none was that operator's own, which is told instead,
   * as it would be without the blocks (`failedBeforeBlock`, whose classes before the first block alone count);
   * when every failure (before such blocks) was a rate limit, 429 with the least delay any upstream stated
   * (none invented); otherwise the last failure's error. An upstream's `x-should-retry: false` on it is passed
   * on when no route of another operator could still have been sent the request (`sendableElsewhere`). An image
   * the provider did not draw, without a stated delay, waits what Gray's own repeat would have waited first
   * (RETRY_BACKOFF_MS, rounded up to seconds). Null when no attempt failed.
   */
  private countedFailures(): readonly ExhaustedAttemptFailure[] {
    const before = this.failedBefore();
    return before === null ? this.tried.failures : this.tried.failures.slice(0, before.counted);
  }

  /** The earlier failure the client is told in place of the last (`failedBeforeMove`, `failedBeforeBlock`). */
  private failedBefore(): FailedBefore | null {
    return this.failedBeforeMove ?? this.failedBeforeBlock;
  }

  /** True when at least one failure occurred (before trailing account blocks) and every failure was vendor-throttled or pacing-declined. */
  allFailuresThrottled(): boolean {
    return allThrottledOrPacing(this.countedFailures());
  }

  /** Pure exhausted-route verdict over the counted failures (before trailing account blocks). */
  exhaustedVerdict(): ExhaustedVerdict {
    return evaluateExhaustedVerdict(this.countedFailures());
  }

  /**
   * Whether every route that could take the request refused it before any vendor call, naming no wait
   * (`refused_by_every_route`): every failure so far was such a refusal (`preDialRefusals`: the 503 `relay_declined`
   * form without a pacing wait, or a relay-local request-refusal 4xx in `{400, 404, 413, 422}`), and every eligible
   * route was sent the request, save those of operators the request may not go to. Sending the same request again
   * unchanged meets the same refusals, so `lastError` answers `422 request_refused_by_routes` (`x-should-retry: false`).
   * A route passed over (full, in recovery, held off), an untried one, a pacing decline, a 429 `stack_account_cooling`
   * decline, a decline of unknown form, a relay auth/config refusal (`401`, `403`, `407`), a transient 4xx (`408`,
   * `425`, `429`), or any other failure leaves the answer retryable.
   */
  refusedByEveryRoute(): boolean {
    const tried = this.tried;
    if (tried.preDialRefusals.length === 0 || !tried.preDialRefusals.every(Boolean)) return false;
    const otherOperators = this.allowsOtherOperators();
    return this.eligible().every((r) => tried.wasSent(r) || (!otherOperators && !tried.operatorTried(r.record.operator)));
  }

  /**
   * The answer for the model held when every route that could take the request declined while egress held every
   * account of its route for the model (`heldAnswers`), and every eligible route was sent the request, save those of
   * operators the request may not go to; null otherwise. A hold ends when a test of the model passes, so the answer
   * is retryable, with `Retry-After` `MODEL_UNAVAILABLE_RETRY_AFTER_SECONDS`. A route passed over, an untried one, or any
   * other failure among them leaves the request to the other rules of `lastError`.
   */
  heldByEveryRoute(): ApiError | null {
    const tried = this.tried;
    const answer = tried.heldAnswers.at(-1) ?? null;
    if (answer === null || !tried.heldAnswers.every((held) => held !== null)) return null;
    const otherOperators = this.allowsOtherOperators();
    if (!this.eligible().every((r) => tried.wasSent(r) || (!otherOperators && !tried.operatorTried(r.record.operator)))) return null;
    return this.unavailableAnswer(answer);
  }

  /** Whether every eligible route's relay has declined every request for the model for hours (`decliningSinceMs`). */
  private everyRouteDeclining(): boolean {
    const eligible = this.eligible();
    return eligible.length > 0 && eligible.every((r) => r.record.decliningSinceMs !== undefined);
  }

  /**
   * `answer` as a model no route could serve now is told: retryable after MODEL_UNAVAILABLE_RETRY_AFTER_SECONDS, or,
   * when every eligible route is declining, the prolonged answer (`PROLONGED_UNAVAILABLE_MESSAGE`): no Retry-After and
   * `x-should-retry: false`.
   */
  private unavailableAnswer(answer: ApiError): ApiError {
    if (this.everyRouteDeclining()) return answer.withMessage(PROLONGED_UNAVAILABLE_MESSAGE).withHelp(null).noRetry();
    return answer.withRetryAfter(BigInt(MODEL_UNAVAILABLE_RETRY_AFTER_SECONDS));
  }

  /**
   * The answer when every route that could take the request failed only before any vendor
   * call because it could not serve the model then: a bare decline in the 503 `relay_declined` form without a pacing wait
   * (the relay's capacity, never a failure of the route), or a hold (`unavailableAnswers`); every eligible route was sent
   * the request, save those of operators the request may not go to. Nothing was asked of a vendor and the same request
   * may pass later, so the client gets a 503, not `request_refused_by_routes` (2026-12-12):
   * - only bare declines: `provider_at_capacity`, `Retry-After` BARE_DECLINE_RETRY_AFTER_SECONDS (2026-12-26: a relay
   *   that serves the model all day and is busy for a moment is not a model that is out);
   * - a hold among them, or every eligible route declining for hours (`decliningSinceMs`): `upstream_model_unavailable`,
   *   as `unavailableAnswer` says it.
   * A relay's own
   * request-refusal 4xx, a pacing or cooling decline, a route untried, or any other failure leaves it to the other rules.
   */
  unavailableAtEveryRoute(): ApiError | null {
    const tried = this.tried;
    const answer = tried.unavailableAnswers.at(-1) ?? null;
    if (answer === null || !tried.unavailableAnswers.every((a) => a !== null)) return null;
    const otherOperators = this.allowsOtherOperators();
    if (!this.eligible().every((r) => tried.wasSent(r) || (!otherOperators && !tried.operatorTried(r.record.operator)))) return null;
    if (tried.preDialDeclines.every(Boolean) && !this.everyRouteDeclining()) return new ApiError(503, PROVIDER_AT_CAPACITY).withRetryAfter(BigInt(BARE_DECLINE_RETRY_AFTER_SECONDS));
    return this.unavailableAnswer(answer);
  }

  /**
   * Whether a request pinned to the endpoint that issued the response it continues (`plan.continuationPinned`) was only
   * declined there, in the bare 503 `relay_declined` form, before any vendor call. A decline is the relay's capacity,
   * not a refusal of the request (`relay_declined` is never a failure), and the pin leaves no other route: the client
   * is told 503 `gateway_capacity` (`stack_capacity`) with Retry-After, retryable, not `request_refused_by_routes`.
   * A pinned request that a relay refused with its own request-refusal 4xx keeps the 422.
   */
  declinedWhilePinned(): boolean {
    return this.plan.continuationPinned === true && this.refusedByEveryRoute() && this.tried.preDialDeclines.every(Boolean);
  }

  /**
   * Whether every attempt of the request ended in a relay's decline before any vendor call, in any form (`declines`),
   * so no vendor was dialed. The client is then told what a request no route could take is told
   * (`declinedEverywhereAnswer`), never the 502 of a provider's error.
   */
  declinedEveryAttempt(): boolean {
    const declines = this.tried.declines;
    return this.last !== null && declines.length > 0 && declines.every(Boolean);
  }

  lastError(sendableElsewhere: () => boolean = () => this.sendableElsewhere()): ApiError | null {
    if (this.last === null) return null;
    if (this.corroboratedForbidden !== null) return providerRequestForbidden();
    const before = this.failedBefore();
    const { outcome, error } = before ?? this.last;
    const verdict = this.exhaustedVerdict();
    let told: ApiError;
    if (verdict.kind === "http429") {
      told = verdict.source === "quota" ? quotaRateLimited(verdict.retryAfterMs) : rateLimited(verdict.retryAfterMs);
    } else if (this.allFailuresThrottled()) {
      // Every attempt was throttled or pacing-declined, but every stated wait exceeded CLIENT_RETRY_AFTER_MAX_SECONDS:
      // fall back to 502 upstream_unavailable instead of handing the client a multi-hour or multi-day Retry-After.
      told = upstreamUnavailable();
    } else if (this.heldByEveryRoute() !== null) {
      // Every route that could take the request was held for the model at egress: the model is out until a test of it
      // passes, so the client gets 503 `upstream_model_unavailable`, retryable, with `Retry-After`.
      // It goes before a pinned continuation's decline (2026-12-12): a held route is the more specific answer,
      // and the longer Retry-After keeps clients off a held model.
      told = this.heldByEveryRoute()!;
    } else if (this.declinedWhilePinned()) {
      // The route a pinned continuation must take declined it before any vendor call: the relay's capacity, which a
      // later try can get past. The bare decline names no wait (the stack VM reads only its status and body), so the
      // Retry-After is the fixed default of `stackPeerCapacityError` (LARGE_BODY_RETRY_AFTER_SECONDS).
      told = stackPeerCapacityError();
    } else if (this.unavailableAtEveryRoute() !== null) {
      // Every route that could take the request declined it before any vendor call (or was held); a later try may pass:
      // 503 `provider_at_capacity` for bare declines alone, else 503 `upstream_model_unavailable`, both with Retry-After.
      told = this.unavailableAtEveryRoute()!;
    } else if (this.refusedByEveryRoute()) {
      // Every route that could take the request refused it before any vendor call, at least one with a relay-local
      // request-refusal 4xx in {400, 404, 413, 422} (every route only declining is `unavailableAtEveryRoute`): sending it
      // again unchanged meets the same refusals, so the client gets `422 request_refused_by_routes` (`x-should-retry: false`).
      // The last refusal's own words when it has them (`restoredMediaRefused`).
      told = error.code === "request_refused_by_routes" ? error : requestRefusedByRoutes();
    } else if (error.retryAfter !== undefined && error.retryAfter > BigInt(CLIENT_RETRY_AFTER_MAX_SECONDS)) {
      told = error.status === 429 ? upstreamUnavailable() : error.withRetryAfter(BigInt(CLIENT_RETRY_AFTER_MAX_SECONDS));
    } else {
      told = error;
    }
    if ((outcome.shouldRetry === false && !sendableElsewhere()) || told.retry === false) {
      told = nonRetryable(told);
    }
    if (outcome.class === "no_image" && outcome.retryAfterMs === undefined) told = told.withRetryAfter(retryAfterSeconds(this.plan.retry.backoffMs));
    return told;
  }

  /**
   * The held refusal the client is told when the attempt after it failed on its own account
   * (`HeldRefusal::told_on_failure`): not a block on a supplier's account once an attempt followed it, since a
   * later try can get past another operator's own failure; and none when a failure before blocks or before a
   * move is told in its place, whose refusal held is dropped untold (`stop`).
   */
  heldToTell(): HeldRefusal | null {
    if (this.corroboratedForbidden !== null) return null;
    const held = this.held;
    if (held === null || this.failedBefore() !== null) return null;
    return held.block !== undefined && held.followed ? null : held;
  }
}

/**
 * Strips retry advice from an error message or remedy hint when `Dispatcher.lastError` marks the
 * answer `x-should-retry: false`, so the body never contradicts the header by telling the caller
 * to retry.
 */
function withoutRetryAdvice(text: string): string {
  if (!/retry/i.test(text)) return text;
  let cleaned = text
    .replace(/; retry later, or ([^.]+)\./gi, "; $1.")
    .replace(/; retry, or ([^.]+)\./gi, "; $1.")
    .replace(/; retry after [^,]+, and if it keeps failing, ([^.]+)\./gi, "; $1.")
    .replace(/; retry(?: the request)?\./gi, ".")
    .replace(/, or retry later\./gi, ".")
    .replace(/, then retry\./gi, " and send the request again.")
    .replace(/\s*Retry later, or choose another model\./gi, " Choose another model.")
    .replace(/\s*Retry after [^,]+, or ([^.]+)\./gi, (_, rest: string) => ` ${rest[0]!.toUpperCase()}${rest.slice(1)}.`)
    .replace(/\s*Retry in \d+ seconds\./gi, " Choose another model.")
    .replace(/\s*Retry, or change the request\./gi, " Change the request.")
    .replace(/\s*Retry; if it keeps failing, ([^.]+)\./gi, (_, rest: string) => ` ${rest[0]!.toUpperCase()}${rest.slice(1)}.`)
    .replace(/\s*Retry(?: the request| in a moment| in a few seconds| after [^.]*)?\./gi, "")
    .trim();
  if (/retry/i.test(cleaned)) {
    cleaned = cleaned
      .split(/(?<=[.!?])\s+/)
      .filter((sentence) => !/retry/i.test(sentence))
      .join(" ")
      .trim();
  }
  return cleaned.length > 0 ? cleaned : "Sending it again unchanged will fail the same way.";
}

/** Marks `error` non-retryable (`x-should-retry: false`) and removes any retry advice from its message and remedy hint. */
function nonRetryable(error: ApiError): ApiError {
  let out = error.noRetry();
  const base = out.ownMessage ?? catalog(out.code)[0];
  if (/retry/i.test(base)) out = out.withMessage(withoutRetryAdvice(base));
  const hint = out.metadata.remedy_hint;
  if (typeof hint === "string" && /retry/i.test(hint)) {
    out = out.withMeta("remedy_hint", withoutRetryAdvice(hint));
  }
  return out;
}
