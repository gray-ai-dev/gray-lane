/**
 * The stack relay's peer hop (`InferenceRun`, inference.ts, S22-S27): an attempt's plan and call, its sending and
 * follow-up, a failed or uncommitted hop, a vendor's answer passed over or served, a relay change's refusal, and what
 * the client and the receipt are told of the stack's stream.
 */
import { emitStructuredLog } from "@gray/config/wide-log";
import { PEER_FAILED_CODES, StackEventsChain } from "@gray/attest";
import { ApiError, CLIENT_RETRY_AFTER_MAX_SECONDS, type Outcome as RetryOutcome, type Stop, bareOutcome, classify, classifyEvent, headerReader, modelUnavailable, restoredMediaRefused, retryAfterSeconds, shapeOf, upstreamUnavailable } from "@gray/errors";
import type { Json } from "@gray/json";
import { type LaneProtocol, type LaneStackVendor, StackEventDigester, checkOfficialUpstream } from "@gray/lane";
import { EGRESS_PEER_UNSENT_CODES, EGRESS_RESTORED_MEDIA_CODE, PEER_GATE_REFUSED, PEER_OVERLOADED_CODE, PEER_PLAN_CODES, RELAY_ERROR_STATUS_CODE, RELAY_PACING_DECLINED_CODE, STACK_FAULT_WHYS, canonicalRouteAttemptCode, classifyStackNotDialed } from "@gray/lane-wire";
import type { BodyLayout } from "@gray/protocol";
import { bodyTooLarge, egressBodyTooLarge } from "../body.ts";
import { platformTimers } from "../client.ts";
import { Dispatcher } from "../dispatcher.ts";
import { PEER_CAPACITY_CODES, PEER_DEFAULT_MAX_BODY_BYTES, STACK_BODY_MAX_BYTES, VM_BODY_LIMIT_SOURCE, overStackBody, gatewayMemoryCapacityError, stackPeerCapacityError } from "../lane/body-limits.ts";
import { type PeerHopBody, peerHopBody as composePeerHop } from "../lane/claude-code-user-id.ts";
import { stackFillOutputWanted } from "../lane/fill-output-gate.ts";
import { bodyHashOf, egressRefused, laneSafeLog } from "../lane/hooks.ts";
import type { LanePeerCall, Peer } from "../lane/peer-model.ts";
import { FULL_PEER_REPEAT_MS, peerRefusedBody } from "../lane/full-peers.ts";
import { type ExpandZeroRetentionResult, ExpandedBodyTooLargeError } from "../lane/responses-continuation.ts";
import { newLaneReceiptId } from "../lane/run-common.ts";
import { stackStreamOptionsUnusable } from "../lane/stack-rewrite.ts";
import { LANE_RELAY_FAILED, laneFaultError, newStackRid, peerEndVerdict, stackPeerHeaders, stackRawQuery } from "../lane/stack.ts";
import { relayFaulted, stackFaultWhy } from "../lane/stack-fault.ts";
import { isolateAccountFaults } from "../account-faults.ts";
import { clientClassOf, clientMaySendTo } from "../route-clients.ts";
import { type Route, rankKeyOf } from "../routes.ts";
import type { AccountFaultVerdict } from "@gray/routing";
import type { RequestOutcome } from "../sinks.ts";
import { laneVendor, permitKey } from "./attempt-pure.ts";
import { declineStatusOf, PEER_END_WAIT_MS, passesToNextRoute, peerEndedOutcome, refusedTheRelaysAccount } from "./peer-end.ts";
import { pinnedByCustomer, unsentOutcome } from "./settle-pure.ts";
import { entryPeers, rankRegion } from "./stack-routes.ts";
import type { Attempt, Dispatch, PeerOutcome, SendResult, Sent, StackAnswerer, StackPassthrough, StackPlan, Stopped, Uncommitted } from "./types.ts";
import { type ZdrRun, laneZdrExpansionFor } from "./zdr.ts";
import { laneConversationFor } from "./lane-attempt.ts";
import { abandonLease, classifyContext, endAttempt, failAttempt, noteAgentRefusal } from "./attempt.ts";
import { releaseHold } from "./hold.ts";
import { openLaneSent, stackErrorWritten } from "./lane-receipt.ts";
import { type RecordRun, attachModelCheckAttemptHeaders, droppedHeader, record } from "./record.ts";
import { requestDeadline } from "./request-body.ts";
import { attachModelCheckErrorCode, entryErrorStatus } from "./model-check-detail.ts";

/** What stack-peer.ts needs of the run beyond its state: the steps of other sections it calls. */
export interface StackPeerRun extends RecordRun, ZdrRun {}

/** Closed allowlist of canonical stack VM / hop `not_dialed` codes, derived directly from the wire contracts. */
const STACK_NOT_DIALED_CODES: ReadonlySet<string> = new Set<string>([
  ...PEER_PLAN_CODES,
  ...STACK_FAULT_WHYS,
  ...PEER_FAILED_CODES,
  PEER_OVERLOADED_CODE,
  // Egress's wire codes, `peer_session_full` among them (recorded in the receipt as `peer_session_refused`).
  ...EGRESS_PEER_UNSENT_CODES,
]);

/** A stack VM's `not_dialed` `egress_limit`: its egress refused the call at its budget before any vendor dial. */
const STACK_EGRESS_LIMIT_CODE = "egress_limit" satisfies (typeof STACK_FAULT_WHYS)[number];

/** Maps a `not_dialed` code through the closed wire allowlist, falling back to `"other"` so arbitrary partner text is never logged. */
export function canonicalNotDialedCode(code: string): string {
  return STACK_NOT_DIALED_CODES.has(code) ? code : "other";
}

/** Highest advertised `maxBodyBytes` across `peers`, or conservative 4 MiB default when none are present. */
export function maxPeerBodyLimit(peers: readonly Peer[]): number {
  if (peers.length === 0) return PEER_DEFAULT_MAX_BODY_BYTES;
  let max = peers[0]!.maxBodyBytes;
  for (let i = 1; i < peers.length; i += 1) {
    if (peers[i]!.maxBodyBytes > max) max = peers[i]!.maxBodyBytes;
  }
  return max;
}

/** Filters `peers` to those whose advertised `maxBodyBytes` can hold both `baseLen` and `hopLen`. */
export function eligiblePeersForBody(peers: readonly Peer[], baseLen: number, hopLen: number | null = null): Peer[] {
  return peers.filter((peer) => !overStackBody(baseLen, hopLen, peer.maxBodyBytes));
}

/**
 * What an attempt at a stack route is made of (S23, docs/confidential-lane-stack-routing.md section 4.5), or why none
 * can be made: the client's bytes held whole (or their zero-retention expanded bytes), a protocol the hop serves, an
 * official upstream, and a usable peer of the route's relay whose advertised `max_body_bytes` fits the body. Only an
 * entry plans one: a stack relay's own VM refuses every customer key (`lane_entry_required`), and a lane with no peers
 * routes no stack route (`laneRoutes`).
 */
export function stackPlan(run: StackPeerRun, route: Route, o?: Dispatch): StackPlan {
  const peers = entryPeers(run)!;
  const lane = route.record.lane;
  if (run.laneRelays.laneReceived === null) return { ok: false, code: "body_not_held" };
  // A VM whose accounts, or whose release, may hand the request to an account that does not take its client gets none.
  const pinned = lane === undefined || lane === null ? [] : peers.registry.usable(lane.relayId).filter((peer) => clientMaySendTo(run.client.client, route.record, peer));
  if (pinned.length === 0) return { ok: false, code: "peer_unpinned" };
  // A stack VM whose egress budget already cut a dialed answer of this request gets none of its other routes.
  const cut = run.stackPeer.stackCapacityCut?.peers;
  // Nor does one that had no room for the body: only the route it refused may ask it again (the dispatcher's repeat), after
  // the relay's other VMs, which may have room.
  const full = run.stackPeer.stackFull;
  let usable = cut === undefined && full == null ? pinned : pinned.filter((peer) => cut?.has(peer) !== true && full?.get(peer)?.has(route.record.endpointId) !== false);
  if (full != null) usable = [...usable.filter((peer) => !full.has(peer)), ...usable.filter((peer) => full.has(peer))];
  if (usable.length === 0) return { ok: false, code: "peer_capacity" };
  const peerMax = maxPeerBodyLimit(usable);
  const parsedBody = o?.parsed.value ?? run.zdr.laneZdrRequestBody;
  let expansion: ExpandZeroRetentionResult | null;
  try {
    expansion = parsedBody === null ? null : laneZdrExpansionFor(run, route.record, parsedBody, peerMax);
  } catch (error) {
    if (error instanceof ExpandedBodyTooLargeError) return { ok: false, code: "body_over_stack_limit", limitBytes: error.limitBytes };
    throw error;
  }
  const baseBytes = expansion?.changed ? expansion.expandedBytes : run.laneRelays.laneReceived;
  if (overStackBody(baseBytes.length, null, peerMax)) {
    return { ok: false, code: "body_over_stack_limit", limitBytes: peerMax, actualBytes: baseBytes.length };
  }
  const official = checkOfficialUpstream(route.record.url);
  if (!official.ok) return { ok: false, code: "upstream_not_official" };
  const protocol = route.record.protocol;
  if (protocol !== "anthropic_messages" && protocol !== "open_ai_chat" && protocol !== "open_ai_responses") return { ok: false, code: "protocol" };
  const vendor = laneVendor(official.vendor);
  const hop = peerHopBody(run, protocol, lane!.relayId, vendor, baseBytes, o?.parsed.value, expansion?.changed ? null : o?.parsed.layout);
  if (hop === null) return { ok: false, code: "stack_rewrite_refused" };
  // Filter peers by their negotiated `max_body_bytes` against both base and hop lengths so mixed-version
  // partner relays running 4 MiB patches never receive >4 MiB bodies from Entry CVMs.
  const eligible = eligiblePeersForBody(usable, baseBytes.length, hop.bytes.length);
  if (eligible.length === 0) {
    return { ok: false, code: "body_over_stack_limit", limitBytes: peerMax, actualBytes: Math.max(baseBytes.length, hop.bytes.length) };
  }
  return { ok: true, vendor, peers: eligible, expansion };
}

/**
 * The bytes the peer hop to `relayId`'s VM carries (`lane/claude-code-user-id.ts` `peerHopBody`): `baseBytes` (the
 * client's bytes or the zero-retention expanded bytes) with the entry's declared ops, a Claude Code `metadata.user_id`
 * replaced by the stand-in for this workspace, key and relay (any other `user_id` removed), `/provider` removed when
 * the client stated its routing preference in the body, and on a Codex route (`vendor` `chatgpt_codex`) a string
 * `input` wrapped as a message (`wrap_input_text`). The ops are declared on each `peer.forwarded` of the outer
 * receipt, and the customer's verifier replays them before comparing with the stack VM's inner receipt. Null when they
 * do not apply (the route is passed over). Cached per relay and vendor: one relay may serve a Responses model on
 * api.openai.com and on chatgpt.com, and only the Codex route's hop body carries the wrap.
 */
export function peerHopBody(
  run: StackPeerRun,
  protocol: LaneProtocol,
  relayId: string,
  vendor: LaneStackVendor,
  baseBytes?: Uint8Array,
  value?: Json,
  layout?: BodyLayout | null,
): PeerHopBody | null {
  const base = baseBytes ?? run.laneRelays.laneReceived;
  if (base === null || run.lane === null) return null;
  const cacheKey = `${relayId}\u0000${vendor}`;
  const cached = run.stackPeer.peerHops.get(cacheKey);
  if (cached !== undefined && cached.base === base) return cached;
  const key = run.caller.key;
  const hop = composePeerHop({
    protocol,
    base,
    ...(value === undefined || base !== run.laneRelays.laneReceived ? {} : { value }),
    ...(layout === undefined || base !== run.laneRelays.laneReceived ? {} : { layout }),
    stripProvider: run.routing.stripProvider,
    key: run.lane.state.affinityKey,
    owner: key === null ? null : { workspaceId: key.workspaceId, keyId: key.keyId },
    relayId,
    codex: vendor === "chatgpt_codex",
  });
  if (hop === null) return null;
  run.stackPeer.peerHops.set(cacheKey, { ...hop, base });
  return hop;
}

/**
 * The plan of one attempt at a stack route (relay standard v1.7, `stack-rewrite.ts`): a Chat stream whose
 * `stream_options` is not an object reaches no container over the hop, and the route is passed over.
 */
export function stackAttemptPlan(run: StackPeerRun, route: Route, o: Dispatch): StackPlan {
  const plan = stackPlan(run, route, o);
  if (!plan.ok) return plan;
  const protocol = route.record.protocol as LaneProtocol;
  if (stackStreamOptionsUnusable(protocol, o.canonical.stream, o.parsed.value)) return { ok: false, code: "stream_options_unusable" };
  return plan;
}

/**
 * An entry's attempt at a stack route (section 4.5): one envelope per peer it is sent to, under the request's hop
 * rid and this attempt's number, with the outer receipt's id it promises and what the request has left.
 */
export function peerCall(run: StackPeerRun, plan: Extract<StackPlan, { ok: true }>, attempt: Attempt, o: Dispatch): LanePeerCall {
  const peers = entryPeers(run)!;
  const lane = run.lane!;
  const protocol = attempt.route.record.protocol as LaneProtocol;
  run.stackPeer.peerRid ??= newStackRid();
  run.receipt.laneReceiptId ??= newLaneReceiptId();
  const baseBytes = plan.expansion?.changed ? plan.expansion.expandedBytes : run.laneRelays.laneReceived!;
  const conversation = attempt.route.record.lane === undefined || attempt.route.record.lane === null ? undefined : laneConversationFor(run, attempt.route.record.lane.relayId);
  // `stackPlan` made this relay's hop body (a usable peer of the route's relay), so it is there.
  const hop = peerHopBody(run, protocol, attempt.route.record.lane!.relayId, plan.vendor, baseBytes, o.parsed.value)!;
  const url = run.request.url;
  const query = stackRawQuery(url);
  const call = peers.call({
    peers: plan.peers,
    entry: lane.state.keysetDigest,
    rid: run.stackPeer.peerRid,
    n: attempt.index + 1,
    receiptId: run.receipt.laneReceiptId,
    route: { endpoint: attempt.route.record.endpointId, protocol, model: attempt.route.record.model },
    path: query === "" ? run.path : `${run.path}?${query}`,
    headers: stackPeerHeaders(run.request.headers, protocol),
    body: hop.bytes,
    budgetMs: requestDeadline(run, o.bodyRead) - run.deps.clock(),
    // Relay standard v1.7: the conversation id at the route's relay, derived with this entry's boot key, since the
    // envelope names no workspace.
    ...(conversation === undefined ? {} : { conversation }),
    // The customer's opt-out from relays' own changes, which the stack VM registers (docs/relay-request-changes.md).
    ...(run.routing.preference.relayChanges === "exclude" ? { relayChanges: "exclude" as const } : {}),
    clientClass: clientClassOf(run.client.client),
    // A streamed Codex answer's empty terminal output, filled by the stack VM (only there: backend.ts reads the word for
    // a streamed Responses request at a Codex route) for a client that can verify the declared rewrite
    // (lane/fill-output-gate.ts).
    ...(stackFillOutputWanted(run.request.headers) ? { fillOutput: true } : {}),
    // Named by a violation the stack VM reports (docs/design/relay-ejection.md section 3).
    requestId: run.requestId,
    egress: run.outbound.fetch(peers.egress),
    clock: run.deps.clock,
    timers: run.deps.timers ?? platformTimers,
    signal: attempt.controller.signal,
  });
  const expansion = plan.expansion;
  run.stackPeer.lanePeerExpansions.set(
    call,
    expansion !== undefined && expansion !== null && expansion.changed
      ? {
          changed: expansion.changed,
          previousResponseIdExpanded: expansion.previousResponseIdExpanded,
          itemReferencesExpanded: expansion.itemReferencesExpanded,
          includeEncryptedReasoningAdded: expansion.includeEncryptedReasoningAdded,
          expandedBodySha256: expansion.expandedBodySha256,
        }
      : null,
  );
  run.stackPeer.peerHopEvents.set(call, hop.events);
  return call;
}

/**
 * One attempt over the peer hop (docs/confidential-lane-stack-routing.md section 4.7), until its answer commits on the
 * stack VM or the attempt ends:
 *
 * - a dial that sent nothing (egress's `sent: 0` codes, at each origin of the relay in turn) and a refusal before any
 *   frame dialed no vendor: the next route may go. `401 peer_unknown` (the stack VM lost its entries) is answered once
 *   with a hello and the same route again, within the attempt's bound (section 5, row 8); `403 peer_audience` (its
 *   workerd restarted, a new keyset) ends the pin, re-pinned behind the request, and the next origin or route may go;
 * - `head` and `end` with nothing released: `end` says not dialed, the vendor's error, or dialed and failed;
 * - a request that may have reached the stack VM with nothing saying what became of it (`peer_failed_after_send`, a
 *   silence past egress's bound, the attempt's own bound): the follow-up decides (`peerFollowUp`).
 *
 * The receipt id is promised from here, as the envelope names it; the client's answer is digested as a stack
 * request's (`stackClient`), so the outer `response.returned` is computed as the inner one is (L6).
 */
export async function sendPeer(run: StackPeerRun, attempt: Attempt, call: LanePeerCall, until: number, attemptBound: number | null = null): Promise<SendResult> {
  const { clock } = run.deps;
  const timers = run.deps.timers ?? platformTimers;
  const deadlineTimer = timers.setTimeout(() => attempt.controller.abort("attempt_deadline"), Math.max(0, until - clock()));
  const probeController = new AbortController();
  let settled = false;
  let boundTimer: unknown = null;
  if (attemptBound !== null && attemptBound < until) {
    boundTimer = timers.setTimeout(() => {
      void (async () => {
        if (settled || run.presence.gone || attempt.controller.signal.aborted || call.head !== null) return;
        // Nothing was sent to a pinned peer yet: safe to cut at the attempt bound and move to another supplier.
        if (call.envelopeSha256 === null) {
          attempt.controller.abort("attempt_deadline");
          return;
        }
        // Probe read-only before cutting: a call already dialed at the relay keeps running to `until`
        // (UPSTREAM_HEADER_MS), while one still undialed (`unknown` / `registered`) is aborted and confirmed
        // via post-abort `peerFollowUp` before any other supplier is tried (S25).
        const left = run.budget.preWait(run.deps.cfg.peerFollowUpMs);
        const state = left <= 0 ? null : await call.peekState(Math.min(until, clock() + left), probeController.signal);
        if (settled || run.presence.gone || attempt.controller.signal.aborted || call.head !== null) return;
        if (state === "unknown" || state === "registered") attempt.controller.abort("attempt_deadline");
      })();
    }, Math.max(0, attemptBound - clock()));
  }
  const clearBound = (): void => {
    if (boundTimer !== null) timers.clearTimeout(boundTimer);
  };
  const unsubscribe = run.presence.onLeave(() => attempt.controller.abort("client_left"));
  run.stackPeer.peerCalls.push(call);
  if (run.stackPeer.stackClient === null) {
    run.stackPeer.stackClient = { digester: new StackEventDigester(), chain: new StackEventsChain(), body: [], bodyBytes: 0 };
    run.presence.onLeave(() => {
      const client = run.stackPeer.stackClient!;
      run.stackPeer.stackLeft ??= { answered: client.chain.count() > 0 || client.bodyBytes > 0, bodyHash: run.receipt.laneResponse?.bodyHash() ?? bodyHashOf(new Uint8Array(0)) };
    });
  }
  openLaneSent(run);
  try {
    const registry = entryPeers(run)!.registry;
    let sent = await call.send();
    if (sent.kind === "unsent" && sent.code === "peer_unknown") {
      if (await registry.rehello(call.peer, attemptBound ?? until)) sent = await call.send();
      else call.close();
    }
    if (call.envelopeSha256 !== null) run.receipt.lastForwardedReceipt = "peer";
    // A peer this attempt found down or rebooted is attested again behind the request, never inside its wait (L5).
    if (sent.kind !== "answered" && sent.kind !== "ended") run.ctx.waitUntil(registry.maintain());
    switch (sent.kind) {
      case "answered":
        return { kind: "answered", response: sent.response };
      case "ended":
        return { kind: "peer", outcome: peerEndedOutcome(sent.end, sent.head, sent.body) };
      case "unsent":
        return {
          kind: "peer",
          outcome: {
            kind: "not_dialed",
            code: sent.code,
            ...(call.egressRefusal === null ? {} : { egress: call.egressRefusal }),
            ...(sent.retryAfterSeconds === undefined ? {} : { retryAfterSeconds: sent.retryAfterSeconds }),
          },
        };
      case "aborted":
        // The client left. The attempt's recovery lease goes back only when the request never reached the stack VM, or the
        // follow-up says no vendor was dialed (review r17-gateway-5 minor 39). The attempt ends once the follow-up says
        // whether a vendor was: only then may the leaving count, against its route when it waited too long (attempt.ts
        // `endLeft`), else toward its key's limit (`noteUnanswered`).
        if (run.presence.gone) {
          if (call.stored() === null) {
            abandonLease(run, attempt.route);
            return { kind: "left", silent: false };
          }
          const outcome = await peerFollowUp(run, call, "peer_aborted");
          if (outcome.kind === "not_dialed") abandonLease(run, attempt.route);
          const followUp = outcome.kind === "not_dialed" || outcome.kind === "relay_failed" ? outcome.followUp : undefined;
          return { kind: "left", silent: outcome.kind === "relay_failed" && outcome.followUpHung !== true, ...(followUp === undefined ? {} : { peerFollowUp: followUp }) };
        }
        return { kind: "peer", outcome: await peerFollowUp(run, call, "peer_aborted") };
      case "unknown":
        return { kind: "peer", outcome: await peerFollowUp(run, call, sent.code) };
    }
  } finally {
    settled = true;
    probeController.abort("send_peer_done");
    timers.clearTimeout(deadlineTimer);
    clearBound();
    unsubscribe();
  }
}

/**
 * The late facts of an attempt the hop left unknown (section 4.7, row 5): `GET /v1/peer/attempts/<rid>` on a new
 * connection within what the pre phase has left. `unknown` or `registered` dialed no vendor (the next route may go);
 * `dialed`, `done` or no answer may have, and the request is answered 502 and not retried (I3).
 */
export async function peerFollowUp(run: StackPeerRun, call: LanePeerCall, code: string): Promise<PeerOutcome> {
  call.close();
  // PEER_FOLLOW_UP_MS (@gray/config): a new connection and an answer from the stack VM's memory, within the pre phase.
  const left = run.budget.preWait(run.deps.cfg.peerFollowUpMs);
  const answer = left <= 0 ? null : await call.followUp(run.deps.clock() + left);
  if (answer !== null && (answer.state === "unknown" || answer.state === "registered")) return { kind: "not_dialed", code, followUp: answer.state };
  return { kind: "relay_failed", code, ...(answer === null ? { followUpHung: true as const, followUp: "no_answer" as const } : { followUp: answer.state }) };
}

/**
 * Explicit allowlist of relay-local 4xx statuses before any vendor call that refuse the request itself (`400`, `404`,
 * `413`, `422`): the route is not asked again within the request, and when every route refused the request before any
 * vendor call the client gets `422 request_refused_by_routes` (`x-should-retry: false`). A relay's `401`, `403` or
 * `407` refuses Gray rather than the request: it skips that route for this request, stays retryable, and never makes
 * the answer `request_refused_by_routes`.
 */
export const REQUEST_REFUSAL_RELAY_STATUSES: ReadonlySet<number> = new Set([400, 404, 413, 422]);

/**
 * A relay's own 4xx before any vendor call that may pass on a later try (408 Request Timeout, 425 Too Early, 429 Too
 * Many Requests): N4 route activity as any relay-local 4xx, neither a refusal of the request (`refusedPreDial`) nor
 * skipped for same-route repeat.
 */
export const TRANSIENT_RELAY_4XX: ReadonlySet<number> = new Set([408, 425, 429]);

/** The status of the container's `relay_declined` form (`end.decline_status`), the decline that refuses the request itself. */
const RELAY_DECLINED_STATUS = 503;

/**
 * An entry's peer attempt that ended without an answer the request path relays (section 4.7): not dialed is closed
 * as a connection that never reached an upstream, and the next route may go (with none left, the client gets a
 * connection's `upstream_unavailable`; the attempt's record keeps the stack VM's code); the vendor's error that is the
 * supplier's (a rate limit, an overload, a server error, a timeout) lets the next route go as the main gateway's does
 * and is the client's answer if none serves (`stackVendorPassedOver`), one that refused the relay's own account does
 * too but is never the client's answer (`relayAccountRefused`: Gray's error), a 400 of a body the relay's software
 * changed lets one other operator's route go (`relayChangeRefused`), and any other (a refusal of the request) ends the
 * request with it (`passthrough`); an answer the stack VM's trust gate refused is `upstream_trust_policy_rejected`;
 * an answer egress's budget ended before anything was released (`egress_limit`) is the relay's stack overloaded: the
 * next route goes, and with none left the client gets 503 `gateway_capacity` (`stack_capacity`) with Retry-After;
 * anything else is `lane_relay_failed`; either way no other route, nothing charged.
 */
export function peerFailed(run: StackPeerRun, d: Dispatcher, attempt: Attempt, model: string, outcome: PeerOutcome): { readonly kind: "continue" } | Stopped {
  const { clock } = run.deps;
  const elapsed = clock() - attempt.startedAt;
  attempt.peer?.close();
  if (outcome.kind === "not_dialed") {
    if (outcome.egress === "body_too_large") {
      const cap = maxPeerBodyLimit(attempt.peer === undefined ? [] : [attempt.peer.peer]);
      const requiredBytes = Math.max(run.facts.requestBytes, attempt.peer?.bodyBytes ?? 0);
      const error = egressBodyTooLarge(run.protocol, cap, requiredBytes, VM_BODY_LIMIT_SOURCE);
      endAttempt(run, attempt, unsentOutcome(attempt.permit), false, error.code, {
        rejected: true,
        routeAttemptCode: "egress_body_too_large",
      });
      return { kind: "stopped", stop: null, error };
    }
    const cls = classifyStackNotDialed(outcome.code, outcome.egress, outcome.relayStatus);
    const attemptCode = canonicalRouteAttemptCode(outcome.code);
    if (cls === "entry_egress_refusal" && outcome.egress !== undefined) {
      // Egress refused the hop's request itself (its mark, nothing sent): never the relay's failure. Its body budget full
      // is Gray's capacity (429), anything else Gray's error (500); the attempt counts against nothing, and no other
      // route is tried, every route leaving through the same egress (`egressAnswered`).
      // `peer-client.ts` maps egress refusals to `outcome.code = "peer_invalid"` for receipt compatibility while
      // setting `outcome.egress = "capacity" | "refused"`; emit an explicit entry/egress closed code (`egress_limit`
      // or `egress_internal`), NEVER `"peer_invalid"`, so model checks withdraw it as `entry_egress_refusal`.
      const error = outcome.egress === "capacity" ? gatewayMemoryCapacityError() : egressRefused();
      const egressAttemptCode = outcome.egress === "capacity" ? "egress_limit" : "egress_internal";
      endAttempt(run, attempt, unsentOutcome(attempt.permit), false, error.code, {
        rejected: true,
        routeAttemptCode: egressAttemptCode,
        ...(outcome.relayStatus === undefined ? {} : { routeAttemptRelayStatus: outcome.relayStatus }),
      });
      return { kind: "stopped", stop: null, error };
    }
    if (outcome.code === "body_over_stack_limit") {
      // The stack VM (or an older stack egress refusing >4 MiB binary PUT with 400 stack_control_invalid / 413)
      // could not accept the body size without dialing any vendor. Downgrade the peer's advertised ceiling to
      // 4 MiB, leave the route unblamed, and let failover try another compatible route (or return 413 in the
      // client's protocol error shape when no other route can serve it).
      if (attempt.peer !== undefined) {
        attempt.peer.peer.maxBodyBytes = Math.min(attempt.peer.peer.maxBodyBytes, STACK_BODY_MAX_BYTES);
      }
      const requiredBytes = Math.max(run.facts.requestBytes, attempt.peer?.bodyBytes ?? 0);
      const error = bodyTooLarge(run.protocol, STACK_BODY_MAX_BYTES, VM_BODY_LIMIT_SOURCE, requiredBytes);
      run.zdr.bodyLimitRefusal = error;
      abandonLease(run, attempt.route);
      failAttempt(
        run,
        d,
        attempt,
        { ...bareOutcome("connect", elapsed), restoredTooLarge: true },
        error,
        "request_body_limit",
        false,
        false,
        undefined,
        true,
        false,
        undefined,
        true,
        attemptCode,
      );
      const relayId = attempt.route.record.lane?.relayId ?? null;
      const remaining = relayId === null ? [] : eligiblePeersForBody(entryPeers(run)?.registry.usable(relayId) ?? [], requiredBytes);
      if (remaining.length === 0) d.stallRepeat(attempt.route, "request_body_limit");
      return { kind: "continue" };
    }
    const pacingRetryAfterMs = cls === "relay_declined" ? outcome.declineRetryAfterMs : undefined;
    const retryAfterMs =
      pacingRetryAfterMs !== undefined && Number.isFinite(pacingRetryAfterMs) && pacingRetryAfterMs >= 0
        ? Math.round(pacingRetryAfterMs)
        : outcome.code === PEER_OVERLOADED_CODE && outcome.retryAfterSeconds !== undefined && Number.isFinite(outcome.retryAfterSeconds) && outcome.retryAfterSeconds >= 1
          ? Math.round(Math.min(Math.ceil(outcome.retryAfterSeconds), CLIENT_RETRY_AFTER_MAX_SECONDS) * 1000)
          : outcome.code === STACK_EGRESS_LIMIT_CODE || PEER_CAPACITY_CODES.has(outcome.code)
            ? Number(stackPeerCapacityError().retryAfter ?? 0n) * 1000
            : null;
    emitStructuredLog(
        laneSafeLog({
          level: "warn",
          event: "lane_stack_not_dialed",
          request_id: run.requestId,
          endpoint_id: attempt.route.record.endpointId,
          relay: attempt.route.record.lane?.relayId ?? attempt.peer?.peer.target.relayId ?? null,
          code: canonicalNotDialedCode(outcome.code),
          retry_after_ms: retryAfterMs,
          retry_after_present: retryAfterMs !== null,
        }), { stream: "warn" });
    if (cls === "entry_egress_refusal") {
      // Entry/egress/client/policy refusal: excluded from route availability failures (`unsent = true` releases
      // `not_counted` + `providerFailure: false`), continue to next route.
      // N4: for relay-local 4xx on `relay_error_status`, keep the attempt in `routeAttempts` (`keepActivity = true`)
      // with its closed-list `code: "relay_error_status"` and `relayStatus` (`400..499`) so `gray-jobs` can detect
      // the SAME 4xx from >= 2 customer workspaces with zero successes, while keeping single/differing 4xxs out of
      // `f`, breaker, and ranking. Only the explicit allowlist `REQUEST_REFUSAL_RELAY_STATUSES` ({400, 404, 413, 422})
      // counts as refusing the request (`refusedPreDial` -> `422 request_refused_by_routes` when every route refused).
      // Any other non-transient 4xx (including 401, 403, 407, which refuse Gray rather than the request) skips that
      // route for this request (`skipSameRoute`) while staying retryable (`502 upstream_unavailable`). Transient 4xx
      // (`TRANSIENT_RELAY_4XX`: 408, 425, 429) stay retryable and may repeat as a connect failure.
      const relayLocal4xx =
        outcome.code === RELAY_ERROR_STATUS_CODE &&
        typeof outcome.relayStatus === "number" &&
        Number.isInteger(outcome.relayStatus) &&
        outcome.relayStatus >= 400 &&
        outcome.relayStatus <= 499;
      // The stack VM's egress refused the call at its budget before any vendor dial (`backend.ts`
      // `refusedAtBudgetUndialed`): capacity, so the next route goes, and when none is left the client gets
      // 503 `gateway_capacity` (`stack_capacity`) with Retry-After, never a bare 502.
      // An earlier turn's media the relay sent by address (`EGRESS_RESTORED_MEDIA_CODE`): the route would send it again, so
      // it is not repeated, and with no route left the client is told what the relay did (422, no retry). The attempt stays
      // in `routeAttempts` under that code, which is what the refusals are counted by, per relay.
      const restoredMedia = outcome.code === EGRESS_RESTORED_MEDIA_CODE;
      const error = restoredMedia ? restoredMediaRefused() : outcome.code === STACK_EGRESS_LIMIT_CODE ? stackPeerCapacityError() : upstreamUnavailable();
      const refusedPreDial = restoredMedia || (relayLocal4xx && REQUEST_REFUSAL_RELAY_STATUSES.has(outcome.relayStatus!));
      const skipSameRoute = relayLocal4xx && !TRANSIENT_RELAY_4XX.has(outcome.relayStatus!);
      abandonLease(run, attempt.route);
      failAttempt(run, d, attempt, bareOutcome("connect", elapsed), error, outcome.code, false, false, undefined, true, false, undefined, true, attemptCode, relayLocal4xx || restoredMedia, outcome.relayStatus, refusedPreDial, skipSameRoute);
      return { kind: "continue" };
    }
    if (cls === "peer_hop_infra") {
      // Our-side entry->VM hop / pin / session / audience failure: excluded from route availability failures (`f`,
      // breaker, ranking, `provider_failure`), while keeping route activity and closed-list `route_attempts.code`.
      // peerlink refusing the stream at its cap (`PEER_CAPACITY_CODES`), and the VM's lane refusing a request it has no
      // room for (`peer_overloaded`), are the stack's capacity: with no route left the client gets 503
      // `gateway_capacity` (`stack_capacity`) with Retry-After, the VM's own when it names one, never a bare 502.
      const overloaded = outcome.code === PEER_OVERLOADED_CODE;
      const capacity = PEER_CAPACITY_CODES.has(outcome.code);
      const error = capacity || overloaded ? stackPeerCapacityError(outcome.retryAfterSeconds) : upstreamUnavailable();
      const cut = capacity ? (run.stackPeer.stackCapacityCut ??= { peers: new Set(), failovers: 0 }) : null;
      if (cut !== null) {
        // Never the same stack VM again in this request (2026-12-10): the VMs that refused at capacity join
        // the cut set `stackPlan` leaves out, and the route is not repeated (`skipSameRoute`).
        for (const peer of attempt.peer?.capacityRefused ?? []) cut.peers.add(peer);
        if (attempt.peer !== undefined) cut.peers.add(attempt.peer.peer);
      }
      if (overloaded && attempt.peer !== undefined) {
        const { peer } = attempt.peer, full = (run.stackPeer.stackFull ??= new Map()), refused = full.get(peer) ?? new Set();
        full.set(peer, refused.add(attempt.route.record.endpointId));
        // A VM that stays full is asked last for bodies as large, for a while (`goesLast`): no failure of its route.
        peerRefusedBody(peer, run.facts.requestBytes, clock());
      }
      // A full VM's room comes back in seconds: with no other route left, the dispatcher's one repeat asks it again then.
      const failure = overloaded ? { ...bareOutcome("connect", elapsed), retryAfterMs: FULL_PEER_REPEAT_MS } : bareOutcome("connect", elapsed);
      abandonLease(run, attempt.route);
      failAttempt(run, d, attempt, failure, error, outcome.code, false, false, undefined, true, false, undefined, true, attemptCode, true, outcome.relayStatus, false, capacity, undefined, undefined, undefined, undefined, outcome.followUp);
      // Hop refusals alone are bounded by the plan's attempts, not here. Once the request had a dialed egress cut, that
      // cut's one failover is spent: a capacity refusal then ends it with this 503 at once.
      if ((capacity || overloaded) && (run.stackPeer.stackCapacityCut?.failovers ?? 0) >= 1) return { kind: "stopped", stop: null, error };
      return { kind: "continue" };
    }
    if (cls === "relay_declined") {
      // The container's decline, which the stack VM names only with egress's record of no vendor call, stays out of the
      // normal circuit breaker, ranking samples and `route_performance_hours.f`: the isolate-local ranking recovery lease
      // goes back here (`abandonLease`), while `failAttempt(..., declined, pacingRetryAfterMs)` releases the endpoint shard
      // permit as `not_counted: relay_pacing_declined` (when egress proved pacing/rate-limit saturation) or `relay_declined`.
      // Neither `relay_declined` nor `relay_pacing_declined` ever takes a route down, rests it, or suppresses it;
      // egress-proven pacing declines still emit `code: "relay_pacing_declined"` for pacing saturation telemetry and
      // 429 `upstream_rate_limited` exhausted-route replies. A decline in the 503 `relay_declined` form without that wait
      // (`end.decline_status` 503) is the relay's capacity: when every route that could take the request declined it so
      // the client gets 503 `provider_at_capacity` with Retry-After (`upstream_model_unavailable` when a hold is among
      // them), retryable (`Dispatcher.unavailableAtEveryRoute`); beside a relay's own request-refusal 4xx on every other route it ends as
      // 422 `request_refused_by_routes` (`Dispatcher.refusedByEveryRoute`). The 429 `stack_account_cooling` form is accounts cooling, which
      // pass, and a decline whose form the stack VM did not send may be that one: both stay retryable.
      abandonLease(run, attempt.route);
      const declineCode = outcome.declineRetryAfterMs !== undefined ? RELAY_PACING_DECLINED_CODE : attemptCode;
      // Egress holds every account of the route for the model (`end.decline_held`): the model is out until a test of it
      // passes, which is no refusal of the request. When every route that could take it was held so, the client gets 503
      // `upstream_model_unavailable` with Retry-After, retryable (`Dispatcher.heldByEveryRoute`).
      const heldDecline = outcome.declineHeld === true && outcome.declineRetryAfterMs === undefined;
      const refusedPreDial = !heldDecline && outcome.declineRetryAfterMs === undefined && outcome.declineStatus === RELAY_DECLINED_STATUS;
      // The decline's form on its record (`declineStatus`): the declining-route rule (@gray/snapshot declining.ts) counts
      // no 429 `stack_account_cooling` form. A decline egress held is the model held, which the rule counts, whatever
      // form the container answered it in: it records none.
      const declineStatus = heldDecline || declineCode !== attemptCode ? undefined : outcome.declineStatus;
      failAttempt(run, d, attempt, bareOutcome("connect", elapsed), upstreamUnavailable(), outcome.code, false, false, undefined, false, true, outcome.declineRetryAfterMs, true, declineCode, false, outcome.relayStatus, refusedPreDial, false, heldDecline ? modelUnavailable(model) : undefined, refusedPreDial ? modelUnavailable(model) : undefined, declineStatus);
      return { kind: "continue" };
    }
    // Route availability failure (relay-side `not_dialed` answer, route misconfiguration, or unknown code fail-closed):
    // counts in availability/ranking/`route_performance_hours.f` only — never `provider_failure` (blaming the upstream
    // vendor) and never billing. Failover to healthy candidates still runs.
    failAttempt(run, d, attempt, bareOutcome("connect", elapsed), upstreamUnavailable(), outcome.code, false, false, undefined, false, false, undefined, true, attemptCode, false, outcome.relayStatus, false, false, undefined, undefined, undefined, undefined, outcome.followUp);
    return { kind: "continue" };
  }
  if (outcome.kind === "vendor_error") {
    const answeredBy: StackAnswerer = { accountId: outcome.accountId, endpointId: attempt.route.record.endpointId };
    attempt.status = outcome.status;
    // The vendor's allowlisted error headers (`retry-after`, `retry-after-ms`, `x-should-retry`, `content-type`) cross
    // the hop on `head.headers` (`error_headers` capability) so classification and client passthrough both receive them.
    const classified = classify(outcome.status, headerReader(new Headers(outcome.headers)), outcome.body, classifyContext(run, model, attempt.route), elapsed, clock());
    noteAgentRefusal(run, attempt, classified.outcome, { status: outcome.status, body: outcome.body });
    failAttempt(run, d, attempt, classified.outcome, classified.error, "upstream_attempt_failed", false, false, outcome.body);
    if (d.corroboratedForbidden !== null) return { kind: "stopped", stop: "class" };
    if (refusedTheRelaysAccount(classified.outcome)) return relayAccountRefused(run, answeredBy);
    const passthrough: StackPassthrough = { status: outcome.status, body: outcome.body, headers: outcome.headers, answeredBy };
    // The vendor's error is the served attempt's answer (S32), as the stack VM's receipt says it, once the client gets it.
    const peer = attempt.peer;
    const served = (): void => {
      if (peer !== undefined) peer.served = true;
      run.receipt.winningReceipt = "peer";
    };
    if (passesToNextRoute(classified.outcome)) return stackVendorPassedOver(run, attempt, classified.outcome, classified.error, answeredBy, passthrough, served);
    const beforeMove = stoppedBeforeMove(d);
    if (beforeMove !== null) return beforeMove;
    if (outcome.changedBody && relayChangeRefused(run, d, attempt, outcome.status, classified.outcome, classified.error, answeredBy, passthrough, served)) return { kind: "continue" };
    served();
    return { kind: "stopped", stop: null, error: classified.error, passthrough };
  }
  if (outcome.kind === "vendor_event") {
    const answeredBy: StackAnswerer = { accountId: outcome.accountId, endpointId: attempt.route.record.endpointId };
    // The vendor's own error event before the stack VM's commit: answered as the main gateway answers an upstream's
    // in-band error before its commit (`streamFailure`: the status it maps to, `classifyEvent`), and counted as the
    // vendor's, not the relay's.
    const classified = classifyEvent(attempt.route.record.protocol, outcome.event, classifyContext(run, model, attempt.route), elapsed, clock());
    noteAgentRefusal(run, attempt, classified.outcome, { inBand: outcome.event });
    failAttempt(run, d, attempt, classified.outcome, classified.error, "upstream_error", false);
    if (d.corroboratedForbidden !== null) return { kind: "stopped", stop: "class" };
    if (refusedTheRelaysAccount(classified.outcome)) return relayAccountRefused(run, answeredBy);
    // A rate limit, an overload or a server error of the vendor's goes to the next route as the main gateway's does
    // (`passesToNextRoute`); with none left the client gets its classification (`stopError`).
    if (passesToNextRoute(classified.outcome)) return stackVendorPassedOver(run, attempt, classified.outcome, classified.error, answeredBy, null, () => {});
    return stoppedBeforeMove(d) ?? { kind: "stopped", stop: null, error: classified.error };
  }
  // The stack VM's verdict (its trace's fault, else `end.code`): an answer that failed Gray's check is the relay's
  // `upstream_answer_refused`, any other fault of its container `lane_relay_failed`; either counts against its route.
  const fault = attempt.peer?.trace?.calls.at(-1)?.fault ?? null;
  const verdict = peerEndVerdict(fault, { code: outcome.code });
  if (verdict.kind === "gate") {
    // The stack VM's trust gate refused the vendor's answer before its commit (GL-23): the request's own error, an
    // answer defect of the route and not the relay's transport. A vendor was dialed, so no other route (S25).
    run.answer.trustRejected = true;
    const error = new ApiError(502, PEER_GATE_REFUSED);
    failAttempt(run, d, attempt, { ...bareOutcome("answer_defect", elapsed), answered: true }, error, PEER_GATE_REFUSED, false, false, undefined, false, false, undefined, false, PEER_GATE_REFUSED);
    return { kind: "stopped", stop: null, error };
  }
  const code = verdict.kind === "lane" ? verdict.code : LANE_RELAY_FAILED;
  const faultCode = canonicalRouteAttemptCode(fault?.why ?? outcome.code);
  if ((fault?.why ?? outcome.code) === STACK_EGRESS_LIMIT_CODE) {
    // Egress's budget ended a dialed attempt before anything of it was released: the relay's stack is overloaded, the
    // supplier's error (the rule of 2026-12-10 on S25, which lets a supplier's error after a dial go to the next
    // route). Classed as a vendor's 503 overload (`server_error`): the dispatcher's rules for that class pick the next
    // route, and with none left the client gets this attempt's 503 `gateway_capacity` (`stack_capacity`) with
    // Retry-After. Not `throttled`: when every failure is that class the client is told 429 or 502
    // (`Dispatcher.lastError`), never the stack's 503. Nothing was released, so nothing is charged.
    // Never the same stack VM again in this request (`skipSameRoute`, and `stackPlan` leaves its other routes out);
    // one failover to another VM; a second cut ends the request with this 503 (2026-12-10).
    const error = stackPeerCapacityError();
    const cut = (run.stackPeer.stackCapacityCut ??= { peers: new Set(), failovers: 0 });
    if (attempt.peer !== undefined) cut.peers.add(attempt.peer.peer);
    failAttempt(run, d, attempt, { ...bareOutcome("server_error", elapsed), status: 503 }, error, code, false, false, undefined, false, false, undefined, false, faultCode, false, undefined, false, true);
    if (cut.failovers >= 1) return { kind: "stopped", stop: null, error };
    cut.failovers += 1;
    return { kind: "continue" };
  }
  const error = laneFaultError(code, fault?.why ?? stackFaultWhy(outcome.code));
  // The attempt's last vendor call went through its account's proxy and was reset before any answer, and the stack VM
  // says another account of the route could take a call (`end.account_fault`, design-vendor-reset-blast-radius.md): the
  // relay's failure for this request as any other (the same error, nothing charged, no other route), which the route's
  // breaker, ranking and uptime count only when the route's latest attempts were mostly such (`accountFaultCounted`).
  // With no other account free, or no member, it counts as before.
  const accountFault = outcome.healthyAccounts !== undefined && outcome.healthyAccounts >= 1 ? noteAccountFault(run, attempt) : undefined;
  if (accountFault !== undefined && !accountFault.counted) {
    // Its recovery lease goes back, as for an attempt that tells nothing of the route, and no provider failure is noted.
    abandonLease(run, attempt.route);
    failAttempt(run, d, attempt, bareOutcome("transport", elapsed), error, code, false, false, undefined, false, false, undefined, true, faultCode, false, undefined, false, false, undefined, undefined, undefined, accountFault, outcome.followUp);
  } else if (outcome.code === "entry_internal" && !relayFaulted(fault)) {
    // The stack VM ended the answer for a limit or an error of Gray's own (lane/stack-fault.ts, the `gray` row): the same
    // answer to the client and no other route, but nothing counts against the relay's.
    abandonLease(run, attempt.route);
    failAttempt(run, d, attempt, bareOutcome("transport", elapsed), error, code, false, false, undefined, true, false, undefined, true, faultCode, true, undefined, false, false, undefined, undefined, undefined, undefined, outcome.followUp);
  } else if (outcome.followUpHung === true && fault === null) {
    // Follow-up hung without an answer (`answer === null`) and no VM fault was recorded: still answer 502 with no retry
    // (I3, a vendor may have been dialed), but exclude this ambiguous hop failure from route availability (`f`, breaker,
    // ranking, `provider_failure`).
    abandonLease(run, attempt.route);
    failAttempt(run, d, attempt, bareOutcome("transport", elapsed), error, code, false, false, undefined, true, false, undefined, true, faultCode, true, undefined, false, false, undefined, undefined, undefined, undefined, outcome.followUp);
  } else {
    failAttempt(run, d, attempt, bareOutcome("transport", elapsed), error, code, false, false, undefined, false, false, undefined, false, faultCode, false, undefined, false, false, undefined, undefined, undefined, accountFault, outcome.followUp);
  }
  return { kind: "stopped", stop: null, error };
}

/**
 * An account fault at `attempt`'s route (the circuit's key), told to the isolate's guard: its window and whether it
 * counts. A ModelTrace fingerprint probe's is judged by the window and leaves it as it is (`CallerState.fingerprintCheck`).
 */
function noteAccountFault(run: StackPeerRun, attempt: Attempt): AccountFaultVerdict {
  const record = attempt.route.record;
  const faults = run.deps.accountFaults ?? isolateAccountFaults();
  const key = rankKeyOf(record, run.facts.stream === true, rankRegion(run, record));
  return run.caller.fingerprintCheck || pinnedByCustomer(run.caller, run.routing.preference, run.routing.ignoreSingleSupplier) ? faults.judged(key) : faults.fault(key);
}

/**
 * An entry's committed peer answer that failed before the request path committed it (the hop broke after `head`, or
 * the answer was not one the request path takes): with `end` in, it is the end's to say whether a vendor was dialed;
 * without, the follow-up's (F7: a reset after `head` is dialed, 502, nothing charged).
 */
export async function peerUncommitted(run: StackPeerRun, d: Dispatcher, attempt: Attempt, model: string, failure: Uncommitted): Promise<{ readonly kind: "continue" } | Stopped> {
  const call = attempt.peer!;
  // Not dialed, and a whole answer the request path refused, follow the `end` that was in when the request path failed
  // the answer, as before.
  const end = call.end;
  // An answer that ended (Gray's error frame) has its `end` on the way, read for the attempt's answer checks alone,
  // within PEER_END_WAIT_MS (review r14 lane-wire finding 10); one still answering is not waited for. The hop, which
  // its priming kept open (`endKept`), is closed after.
  const late = end === null && !failure.upstreamMayStillWork ? await call.endWithin(run.deps.clock() + run.budget.preWait(PEER_END_WAIT_MS)) : null;
  // The stack VM's verdict on a dialed attempt reads the `end` that came in the wait too: a fault of the relay's or its
  // gate's `cut` (GL-23) is that verdict whenever it arrived. Not dialed, or no verdict, closes as before.
  const verdict = end ?? (late?.dialed === true ? late : null);
  call.close();
  call.served = false;
  run.answerShare.hold(0, run.deps.cfg.answerHeldMaxBytes);
  if (end !== null && !end.dialed) {
    return peerFailed(run, d, attempt, model, {
      kind: "not_dialed",
      code: end.code ?? "peer_invalid",
      ...(end.decline_retry_after_ms === undefined ? {} : { declineRetryAfterMs: Number(end.decline_retry_after_ms) }),
      ...(end.relay_status === undefined ? {} : { relayStatus: Number(end.relay_status) }),
      ...declineStatusOf(end),
      ...(end.decline_held === true ? { declineHeld: true as const } : {}),
    });
  }
  // The stack VM ended an answer it had begun to release for a fault of the relay's (its error frame before the entry's
  // commit): its verdict decides the code, as `peerFailed`'s does, and it counts against the relay's route.
  const judged = verdict === null ? null : peerEndVerdict(call.trace?.calls.at(-1)?.fault ?? null, verdict);
  if (verdict !== null && judged?.kind === "lane") {
    return peerFailed(run, d, attempt, model, {
      kind: "relay_failed",
      code: verdict.code ?? LANE_RELAY_FAILED,
      ...(verdict.account_fault === undefined ? {} : { healthyAccounts: Number(verdict.account_fault.healthy_accounts) }),
    });
  }
  // Its trust gate refused a later part of an answer it had begun to release (a `cut` end, GL-23): as one it refused
  // before its commit, the request's `upstream_trust_policy_rejected` (`peerFailed`).
  if (judged?.kind === "gate") return peerFailed(run, d, attempt, model, { kind: "relay_failed", code: PEER_GATE_REFUSED });
  // A limit of its own ended an answer of which nothing reached the client: as one it ended before its commit.
  if (judged?.kind === "own_limit") return peerFailed(run, d, attempt, model, { kind: "relay_failed", code: "entry_internal" });
  if (end !== null) {
    // A whole answer the request path refused (its trust gate, its protocol checks): the request's own error. The stack
    // VM's attempt is over (`end` is in).
    failAttempt(run, d, attempt, { ...failure.outcome, answered: true }, failure.error, failure.code, false, failure.answered === true);
    return { kind: "stopped", stop: null, error: failure.error };
  }
  return peerFailed(run, d, attempt, model, await peerFollowUp(run, call, "peer_failed_after_send"));
}

/**
 * A stack relay's vendor error that refused the relay's own upstream account (`refusedTheRelaysAccount`: a 401, 402
 * or 403, a quota, the provider's key, credit or standing, or the vendor's block of the account) is the provider's
 * failure, not the client's: passed on, its status and text would tell the client that its own key was refused. So
 * it is not the client's answer (`passthrough`): the attempt failed with its classification as any route's does
 * (`upstream_auth_failed`, `upstream_model_unavailable`, `upstream_account_refused`, nothing charged), and the
 * dispatcher's rules for its class decide the next route (the vendor did no work for it). With none left the client gets that error, Gray's own
 * (`replaced_error` true, no served attempt). The account stays named on the request's row (S27: errors per
 * account) unless a later attempt went to another endpoint (`rowRelayAccount`).
 */
export function relayAccountRefused(run: StackPeerRun, answeredBy: StackAnswerer): { readonly kind: "continue" } {
  run.stackPeer.stackAnswerer = answeredBy;
  return { kind: "continue" };
}

/**
 * A stack relay's vendor error that is the supplier's, not the request's (`passesToNextRoute`: a rate limit, an
 * overload, a server error, a timeout), as any route's: the attempt failed with its classification, and the
 * dispatcher's rules for its class decide the next route, another operator's first (tier A), as the main gateway
 * decides after an endpoint route's 429 or 5xx. Production, 2026-11-20: a relay's subscription account answered 429
 * and the request ended with it, though another relay's route could serve it. The vendor's own status and body stay
 * the client's answer should the request end on it (`stackVendorAnswered`), as before; nothing of it was released.
 * The account stays named on the request's row (S27) unless a later attempt went to another endpoint (`rowRelayAccount`).
 */
export function stackVendorPassedOver(run: StackPeerRun, attempt: Attempt, outcome: RetryOutcome, error: ApiError, answeredBy: StackAnswerer, passthrough: StackPassthrough | null, served: () => void): { readonly kind: "continue" } {
  run.stackPeer.stackVendorAnswer = {
    attempt,
    error,
    passthrough,
    serve: served,
    throttled: outcome.class === "throttled",
    retryAfterMs: outcome.class === "throttled" ? outcome.retryAfterMs : undefined,
  };
  run.stackPeer.stackAnswerer = answeredBy;
  return { kind: "continue" };
}

/**
 * The request ends at the operator it moved to, which refused it: the client is told the failure before the move
 * (`Dispatcher.failedBeforeMove`, `stopError`), and the vendor's refusal is not passed on. Null when the refusal followed
 * no such move, and is the answer.
 */
function stoppedBeforeMove(d: Dispatcher): Stopped | null {
  return d.failedBeforeMove === null ? null : { kind: "stopped", stop: "class" };
}

/**
 * The stack relay's vendor error the dispatcher's stop ends the request on (`stackVendorPassedOver`): its error, its
 * status and body for the client (`passthrough`) and the mark of its attempt as served; none when the client left or
 * a refusal is held (that refusal is told), or when every attempt was throttled/pacing-declined and another route
 * advertised a strictly shorter `Retry-After` (in which case `Dispatcher.lastError()` returns 429 with that shorter wait).
 * Taken once: a model the customer listed next starts without it.
 */
export function stackVendorAnswered(run: StackPeerRun, d: Dispatcher, stop: Stop | null): Pick<Stopped, "error" | "passthrough" | "served" | "vendorAnswer"> | null {
  const changed = relayChangeAnswer(run, d, stop);
  if (changed !== null) {
    run.stackPeer.stackVendorAnswer = null;
    return changed;
  }
  const answer = run.stackPeer.stackVendorAnswer;
  run.stackPeer.stackVendorAnswer = null;
  if (answer === null || stop === "client_left" || d.heldToTell() !== null) return null;
  if (answer.throttled) {
    // Never pass through a vendor 429 whose Retry-After exceeds the outbound client cap (F5 / GW-11);
    // defer to `d.lastError()` which chooses any shorter route wait or falls back to 502.
    if (answer.retryAfterMs !== undefined && retryAfterSeconds(answer.retryAfterMs) > BigInt(CLIENT_RETRY_AFTER_MAX_SECONDS)) {
      return null;
    }
    // Use the single canonical exhausted verdict over counted failures (matching `Dispatcher.lastError()`):
    // when every counted failure was throttled/pacing-declined and the verdict picks a strictly shorter wait
    // (or falls back to 502 because every counted wait exceeded the cap), defer to `d.lastError()`.
    const verdict = d.exhaustedVerdict();
    if (verdict.kind === "http429") {
      if (verdict.retryAfterMs !== undefined && (answer.retryAfterMs === undefined || retryAfterSeconds(verdict.retryAfterMs) < retryAfterSeconds(answer.retryAfterMs))) {
        return null;
      }
    } else if (d.allFailuresThrottled()) {
      return null;
    }
  }
  const capSeconds = BigInt(CLIENT_RETRY_AFTER_MAX_SECONDS);
  if (answer.error.retryAfter !== undefined && answer.error.retryAfter > capSeconds) {
    if (answer.error.status === 429) return null;
    const cappedError = answer.error.withRetryAfter(capSeconds);
    if (answer.passthrough === null) return { error: cappedError, vendorAnswer: true };
    const cappedHeaders: Record<string, string> = {};
    for (const [name, value] of Object.entries(answer.passthrough.headers)) {
      cappedHeaders[name] = name.toLowerCase() === "retry-after" ? String(CLIENT_RETRY_AFTER_MAX_SECONDS) : value;
    }
    return { error: cappedError, vendorAnswer: true, passthrough: { ...answer.passthrough, headers: cappedHeaders }, served: answer.serve };
  }
  return { error: answer.error, vendorAnswer: true, ...(answer.passthrough === null ? {} : { passthrough: answer.passthrough, served: answer.serve }) };
}

/**
 * A vendor's 400 at a stack route whose body the relay's software changed (`changedBody`, from the attempt's inner
 * receipt), refused as the main gateway refuses one (`Dispatcher.fail` holds it): one other operator's route is tried
 * when one could take the request (`sendableElsewhere`), once per request, and no repeat at the same relay
 * (`otherOperatorsOnly`). Production, 2026-11-19: a relay's software moved a client's system prompt and added a
 * 1-hour cache mark after the client's 5-minute one, and Anthropic answered 400 to a request the customer sent
 * correctly. Served there, the held refusal is the first route's failure (`settleHeld`: its breaker and its error
 * rate, the record's code `relay_change_refused`). Refused there too, the request was at fault: the client gets that
 * last 400, the vendor's answer to the latest attempt (the dispatcher holds the later refusal and drops the first, as
 * the main gateway does), and neither relay is held to it. Ended there any other way, or with no other route, the
 * client gets this 400 as before (`relayChangeAnswer`), held against no one. True when the request goes on. Never for
 * a request pinned to the endpoint that issued the response it continues (`lanePin`): that 400 is the client's.
 */
export function relayChangeRefused(run: StackPeerRun, d: Dispatcher, attempt: Attempt, status: number, outcome: RetryOutcome, error: ApiError, answeredBy: StackAnswerer, passthrough: StackPassthrough, serve: () => void): boolean {
  if (status !== 400 || outcome.class !== "refusal" || run.stackPeer.relayChangePermit !== null) return false;
  // A request pinned to the endpoint that issued the response it continues is tried at no other operator: no other
  // relay knows the id it names.
  if (run.admitting.pinned) return false;
  if (!d.refused || d.held?.attempt !== attempt.index || !d.sendableElsewhere()) return false;
  run.stackPeer.relayChangePermit = permitKey(attempt.permit);
  d.otherOperatorsOnly = true;
  run.stackPeer.relayChangeHeld = { attempt, error, passthrough, serve };
  run.stackPeer.stackAnswerer = answeredBy;
  emitStructuredLog({ level: "info", event: "relay_change_refused", request_id: run.requestId, endpoint: attempt.route.record.endpointId, attempt: attempt.index }, { stream: "log" });
  return true;
}

/**
 * The request ends on the vendor's 400 of a relay's change (`relayChangeRefused`): the attempt after it served
 * nothing and refused nothing, so its refusal is still the one held (`heldToTell`). Its status and body are the
 * client's, and its attempt the served one (S32), as before the rule; nothing when the client left. Taken once.
 */
export function relayChangeAnswer(run: StackPeerRun, d: Dispatcher, stop: Stop | null): Pick<Stopped, "error" | "passthrough" | "served" | "vendorAnswer"> | null {
  const held = run.stackPeer.relayChangeHeld;
  run.stackPeer.relayChangeHeld = null;
  d.otherOperatorsOnly = false;
  if (held === null || stop === "client_left" || d.heldToTell()?.attempt !== held.attempt.index) return null;
  run.stackPeer.stackAnswerer = held.passthrough.answeredBy;
  return { error: held.error, vendorAnswer: true, passthrough: held.passthrough, served: held.serve };
}

/**
 * The vendor's own error, from a stack relay's feed (S24): its status and body, the allowlisted
 * headers egress recorded (never its content coding: egress asked for none, and a coded answer is
 * never released) beside Gray's own. The hold is released with the classification's reason.
 */
export function stackPassthrough(run: StackPeerRun, passthrough: StackPassthrough, error: ApiError, reason: string): Sent {
  releaseHold(run, { reason, detail: { code: error.code, status: passthrough.status } });
  const rendered = error.render({ shape: shapeOf(run.path), origins: run.origins, requestId: run.requestId });
  const headers = new Headers(rendered.headers);
  headers.delete("content-length");
  if (Object.keys(passthrough.headers).some((name) => name.toLowerCase() === "content-type")) {
    headers.delete("content-type");
  }
  for (const [name, value] of Object.entries(passthrough.headers)) if (name.toLowerCase() !== "content-encoding") headers.set(name, value);
  run.receipt.laneResponse?.update(passthrough.body);
  run.stackPeer.stackAnswerer = passthrough.answeredBy;
  // The vendor's error is the served attempt's answer, tied by its body digest (S32), not a replacement.
  stackErrorWritten(run, passthrough.body, false);
  run.answer.responseBytes = passthrough.body.length;
  droppedHeader(run, headers);
  attachModelCheckAttemptHeaders(run, headers);
  attachModelCheckErrorCode(run, headers, error.code);
  const outcome: RequestOutcome = passthrough.status >= 500 ? "failed" : "rejected";
  record(run, passthrough.status, outcome, error.code);
  return { kind: "failed", response: new Response(passthrough.body, { status: entryErrorStatus(run, passthrough.status), headers }), code: error.code, outcome };
}

/**
 * Gray cut a committed answer (a charge it could not record, a body limit, a failure of its own): the
 * client got what was sent before the cut, and a stack receipt says Gray ended the answer
 * (`replaced_error`, S32), over the digest of what was sent. A client that left is not a cut of Gray's
 * (`client_left`).
 */
export function stackCut(run: StackPeerRun): void {
  if (run.stackPeer.stackClient !== null) run.stackPeer.stackReplacedError = true;
}

/**
 * The tap of a stack request's client stream (S26 `response.returned`): a stream's events are digested
 * as they are written (S19, WHATWG framing, Gray's own frames included); a non-stream answer's bytes
 * are kept for its body digest. They are never more than ANSWER_HELD_MAX_BYTES, because every body a
 * stack request's client is handed was held whole first, within that row: the container's (refused
 * past it, `answer_too_large`), a buffered Codex terminal response (`upstream_body_limit` past it), an
 * error body (at most the vendor's 64 KiB, or the container's verified bytes). So the receipt always has
 * the digest of what the client got.
 */
export function stackTap(run: StackPeerRun, bytes: Uint8Array): void {
  const client = run.stackPeer.stackClient;
  if (client === null) return;
  if (run.facts.stream) {
    for (const digest of client.digester.write(bytes)) client.chain.push(digest);
    return;
  }
  client.bodyBytes += bytes.length;
  client.body.push(bytes.slice());
}

