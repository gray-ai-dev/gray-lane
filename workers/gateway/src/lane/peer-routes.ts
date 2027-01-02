import type { GatewayConfig } from "@gray/config/gateway";
import { emitStructuredLog } from "@gray/config/wide-log";
import { BodyScanTrapError, type FusedBodyScan, parseStrict, type Json } from "@gray/json";
import { encodePeerAttemptsAnswer, encodePeerDebugAnswer, encodePeerDebugRefusal, PEER_DEBUG_PREFIX, PEER_DEBUG_REFUSAL_STATUS, PEER_HEADER, peerReadsOf, peerRequestIdOf, STACK_CAPABILITY_ACCEPTED_CLIENTS, type PeerDebugRefusalCode } from "@gray/lane-wire";
import { readBody } from "../body.ts";
import {
  LARGE_BODY_RETRY_AFTER_SECONDS,
  STACK_LARGE_BODY_MAX_CONCURRENT,
  laneJsonBodyReservation,
  laneJsonPoolBounds,
  laneRawBodyCap,
  largeBodyGate,
  bodyIdleMs,
} from "./body-limits.ts";
import { logBodyScanTrapped, warnJsonBodyRejected, warnLargeBodyConcurrencyRejected } from "./bridge-budgets.ts";
import { platformTimers, type StreamTimers } from "../client.ts";
import { countTokensProtocol, servedProtocol } from "../paths.ts";
import { trustGate } from "../trust.ts";
import { peerOverloaded, peerRefusal, serveBackend } from "./backend.ts";
import { bridgeFetch, stackTransportOf, type LaneEnv, type LaneIsolate } from "./deps.ts";
import { BridgePeerVerifier, PEER_HELLO_REFUSAL_STATUS, PeerAttempts, PeerState, peerListKeys, verifyEntryReport } from "./peer.ts";
import { laneAlerts } from "./remote/alerts.ts";
import { BackgroundClient } from "./remote/background.ts";
import type { BridgeClientOptions } from "./remote/client.ts";
import type { LaneProcessState } from "./state.ts";
import { aciJson } from "./receipts.ts";
import { stackDebugOf } from "./stack-debug.ts";
import type { CapturedCallInput } from "./stack-debug-record.ts";

/**
 * The peer routes of a stack VM in backend mode (docs/confidential-lane-stack-routing.md sections 4.3, 4.5, 4.6), on
 * its one 443 socket beside the routes it serves everyone:
 *
 * - `GET /v1/peer/challenge` → `{nonce}`; `POST /v1/peer/hello {nonce, report}` → `{entry, not_after_ms}`;
 * - `GET /v1/peer/attempts/<rid>` (enveloped under the follow-up's domain line) → the attempts answer;
 * - `POST /v1/peer/debug/<rid>` (enveloped under the debug hop's domain line) → the attempt's debug share
 *   (docs/design/relay-debug-sharing.md §4, `stack-debug.ts`);
 * - an inference path with `x-gray-peer` → checks 1 to 6, then the attempt's frames (`backend.ts`).
 *
 * Backend mode is on in the relay-stack layout when the VM has the environment's list public keys
 * (`LANE_RELEASE_PUBLIC_KEY`, `LANE_RELEASE_FRESHNESS_PUBLIC_KEY`, measured literals of the stack compose); without them
 * these routes are the lane's 404, and in the default layout they always are: an entry is never a backend.
 */

export const PEER_PREFIX = "/v1/peer/";
export const PEER_CHALLENGE_PATH = "/v1/peer/challenge";
export const PEER_HELLO_PATH = "/v1/peer/hello";
export const PEER_ATTEMPTS_PREFIX = "/v1/peer/attempts/";

/** The largest hello body: one ACI report with its event log (about 30 KiB measured) and the nonce, with room. */
export const PEER_HELLO_MAX_BYTES = 1024 * 1024;

/** One backend per boot state: the peer state, the list refresh its hellos read, and the timers its answers run on. */
export interface Backend {
  readonly peer: PeerState;
  readonly verifier: Pick<BridgePeerVerifier, "refresh">;
  /** The VM's own signed calls to the bridge, for its alert lines. */
  readonly bridge: BridgeClientOptions;
  readonly timers: StreamTimers;
}

const backends = new WeakMap<LaneProcessState, Backend>();
let keysProblemLogged = false;

/**
 * The boot's backend, made at the first peer call, or null when this VM is no backend (the default layout, or no list
 * keys). Malformed keys leave it off and are logged once (the names, never a value).
 */
export function backendOf(state: LaneProcessState, env: LaneEnv & Readonly<Record<string, unknown>>, cfg: GatewayConfig): Backend | null {
  if (state.stack === null) return null;
  const known = backends.get(state);
  if (known !== undefined) return known;
  const keys = peerListKeys(env);
  if (typeof keys === "string") {
    if (!keysProblemLogged) emitStructuredLog({ level: "error", event: "lane_backend_mode_refused", message: `lane backend mode refused: ${keys}` }, { stream: "error" });
    keysProblemLogged = true;
    return null;
  }
  if (keys === null) return null;
  const bridge: BridgeClientOptions = {
    baseUrl: state.bridgeUrl,
    keyId: state.laneKeyId,
    signingKey: state.bridgeSigner,
    fetch: bridgeFetch(env.LANE_BRIDGE, cfg.deployEnv),
    now: state.now,
    onOk: (at) => state.bridgeLiveness.recordOk(at),
  };
  const background = new BackgroundClient(bridge);
  const verifier = new BridgePeerVerifier(background, keys, state.now);
  const peer = new PeerState({ keysetDigest: state.keysetDigest, verify: (report, nonce) => verifyEntryReport(report, nonce, verifier, state.now), now: state.now, attemptsMs: cfg.streamTotalSeconds * 1000 });
  const backend = { peer, verifier, bridge, timers: platformTimers };
  backends.set(state, backend);
  return backend;
}

/** Whether `request` is the peer hop's (a peer path, or an inference path with an envelope). */
export function isPeerRequest(request: Request, path: string): boolean {
  return path.startsWith(PEER_PREFIX) || request.headers.has(PEER_HEADER);
}

/** One peer request of a backend; `ctx` runs the attempt and the list's refresh after the answer opens. */
export async function peerRoute(request: Request, env: LaneEnv, cfg: GatewayConfig, state: LaneProcessState, backend: Backend, isolate: LaneIsolate, path: string, ctx: ExecutionContext): Promise<Response> {
  const { peer, verifier } = backend;
  // The default list is kept current in the background (section 4.2), so a hello rarely waits for a read.
  ctx.waitUntil(verifier.refresh());
  if (path === PEER_CHALLENGE_PATH) {
    if (request.method !== "GET") return methodNotAllowed(state, "GET");
    return aciJson(200, { nonce: peer.challenge() }, state.keysetDigest);
  }
  if (path === PEER_HELLO_PATH) {
    if (request.method !== "POST") return methodNotAllowed(state, "POST");
    return hello(request, cfg, state, peer);
  }
  if (path.startsWith(PEER_DEBUG_PREFIX)) {
    if (request.method !== "POST") return methodNotAllowed(state, "POST");
    const checked = await peer.checkDebug(request.headers.get(PEER_HEADER));
    if (!checked.ok) return checked.code === "peer_overloaded" ? peerOverloaded() : debugRefusal(checked.code);
    if (checked.envelope.rid !== path.slice(PEER_DEBUG_PREFIX.length)) return debugRefusal("peer_malformed");
    const store = stackDebugOf(state, env as LaneEnv & Readonly<Record<string, unknown>>, cfg);
    if (store === null) return debugRefusal("debug_unsupported");
    const granted = await store.grant(checked.envelope);
    ctx.waitUntil(store.report());
    if (!granted.ok) return debugRefusal(granted.code);
    return new Response(encodePeerDebugAnswer(granted.share), { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store" } });
  }
  if (path.startsWith(PEER_ATTEMPTS_PREFIX)) {
    if (request.method !== "GET") return methodNotAllowed(state, "GET");
    const checked = await peer.check(request.headers.get(PEER_HEADER), "attempts");
    if (!checked.ok) return checked.code === "peer_overloaded" ? peerOverloaded() : peerRefusal(checked.code);
    if (checked.envelope.rid !== path.slice(PEER_ATTEMPTS_PREFIX.length)) return peerRefusal("peer_malformed");
    const answer = peer.attempts.answer(PeerAttempts.key(checked.envelope), state.now());
    // The trace goes only to an entry that reads it (`attempts_trace`): an older one parses the answer strictly.
    const trace = answer.trace !== null && peerReadsOf(request.headers).has("attempts_trace") ? { trace: answer.trace } : {};
    return new Response(encodePeerAttemptsAnswer({ state: answer.state, receipt: answer.receipt as Record<string, unknown> | null, ...trace }), {
      status: 200,
      headers: { "content-type": "application/json", "cache-control": "no-store" },
    });
  }
  const served = servedProtocol(request.method, path);
  const counted = served === null ? countTokensProtocol(request.method, path) : null;
  const target = served ?? counted;
  const isCount = counted !== null;
  if (target === null || target.protocol === "gemini" || path.startsWith(PEER_PREFIX)) return peerRefusal("peer_malformed");
  const checked = await peer.check(request.headers.get(PEER_HEADER), "request");
  if (!checked.ok) return checked.code === "peer_overloaded" ? peerOverloaded() : peerRefusal(checked.code);
  if ((checked.envelope.count_tokens === true) !== isCount) return peerRefusal("peer_malformed");
  const protocol = target.protocol;
  // The lane's raw body cap (Tier A + Tier B, up to 32 MiB): no spool, the bytes held whole.
  const cap = laneRawBodyCap(protocol, state.timing.bodyMaxBytes);
  const parseMax = Math.min(cfg.bodyParseMaxBytes, cap);
  const share = isolate.load.answers.share();
  // Per-workspace fairness stays at the entry; the stack VM is guarded by its total JSON pool
  // (`STACK_JSON_HELD_MAX_BYTES`) and large-body concurrency cap only.
  const peerReqId = peerRequestIdOf(request.headers) ?? undefined;
  const jsonReserve = laneJsonBodyReservation(
    share,
    laneJsonPoolBounds(true, state.timing.jsonBodyHeldMaxBytes),
    undefined,
    (reason) => warnJsonBodyRejected(LARGE_BODY_RETRY_AFTER_SECONDS, peerReqId, reason),
    {
      requireWasm: true,
      layoutMaxBytes: isCount ? 0 : parseMax,
      onTrap: (stage) => logBodyScanTrapped(stage, peerReqId),
    },
  );
  const largeBody = largeBodyGate(share, state.timing.largeBodyMaxConcurrent ?? STACK_LARGE_BODY_MAX_CONCURRENT);
  // Attested Entry CVM caller (`peer.check` passed above): pre-allocate the declared Content-Length once
  // after `reserve` admits it, avoiding doubling reallocations and copies on 4–32 MiB peer hops.
  const read = await readBody(
    request,
    { protocol, limit: cap, parseMax, rawMax: cap, waitMs: cfg.requestBodyMs, idleMs: bodyIdleMs(cfg.requestBodyMs), reserve: jsonReserve.reserve, weigh: jsonReserve.weigh, largeBody, whole: true },
    undefined,
  );
  if (!read.ok) {
    jsonReserve.release();
    share.release();
    if (read.error.code === "gateway_capacity") {
      if (read.error.status === 503) {
        warnLargeBodyConcurrencyRejected(LARGE_BODY_RETRY_AFTER_SECONDS, peerReqId);
      }
      return peerOverloaded(read.error.retryAfter === undefined ? undefined : Number(read.error.retryAfter));
    }
    if (read.error.status >= 500) {
      return peerRefusal("entry_internal");
    }
    return peerRefusal("peer_body_mismatch");
  }
  // A body that cannot be read whole is not the one the envelope names.
  if (read.body.tier === "C") {
    jsonReserve.release();
    share.release();
    return peerRefusal("peer_body_mismatch");
  }
  if (!jsonReserve.settle(read.body.bytes.length)) {
    jsonReserve.release();
    share.release();
    return peerOverloaded();
  }
  if (!peer.bodyMatches(checked.envelope, read.body.bytes)) {
    jsonReserve.release();
    share.release();
    return peerRefusal("peer_body_mismatch");
  }
  let preScan: FusedBodyScan | undefined;
  if (jsonReserve.finishScan !== undefined) {
    try {
      preScan = jsonReserve.finishScan(read.body.bytes);
    } catch (error) {
      jsonReserve.release();
      share.release();
      if (error instanceof BodyScanTrapError) {
        return peerRefusal("entry_internal");
      }
      throw error;
    }
  }
  try {
    return serveBackend({
      request,
      protocol,
      path,
      envelope: checked.envelope,
      body: read.body.bytes,
      ...(preScan === undefined ? {} : { preScan }),
      ...(isCount ? { countTokens: true } : {}),
      cfg,
      state,
      relayImage: state.stackConfig.relayImage ?? null,
      config: state.stackConfig.current(ctx),
      transport: stackTransportOf(env.RELAY, env.EGRESS).stackTransport,
      peer,
      gate: trustGate(cfg),
      share,
      clock: state.now,
      timers: backend.timers,
      waitUntil: (promise) => ctx.waitUntil(promise),
      // Gray's request id, for the console's account of a violation only (docs/design/relay-ejection.md section 3).
      violation: (found) => state.stackConfig.violation?.(found, peerRequestIdOf(request.headers), ctx),
      passedOver: (accountIds) => state.stackConfig.passedOver?.(accountIds),
      alerts: laneAlerts(backend.bridge, (work) => ctx.waitUntil(work)),
      ...debugCapture(state, env, cfg),
    });
  } catch (error) {
    share.release();
    throw error;
  }
}

/** `POST /v1/peer/hello`: `{nonce, report}`, read within PEER_HELLO_MAX_BYTES by the strict reader. */
async function hello(request: Request, cfg: GatewayConfig, state: LaneProcessState, peer: PeerState): Promise<Response> {
  const refused = (code: keyof typeof PEER_HELLO_REFUSAL_STATUS): Response => aciJson(PEER_HELLO_REFUSAL_STATUS[code], { code }, state.keysetDigest);
  // Read before any peer check: a sender that stops is cut at BODY_IDLE_MS, as every other body the lane reads.
  const read = await readBody(request, { protocol: "anthropic_messages", limit: PEER_HELLO_MAX_BYTES, parseMax: PEER_HELLO_MAX_BYTES, rawMax: PEER_HELLO_MAX_BYTES, waitMs: cfg.requestBodyMs, idleMs: bodyIdleMs(cfg.requestBodyMs) }, undefined);
  if (!read.ok || read.body.tier === "C") return refused("peer_malformed");
  let value: Json;
  try {
    value = parseStrict(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(read.body.bytes));
  } catch {
    return refused("peer_malformed");
  }
  const body = value !== null && typeof value === "object" && !Array.isArray(value) ? (value as Readonly<Record<string, Json>>) : null;
  if (body === null || Object.keys(body).some((key) => key !== "nonce" && key !== "report") || body.report === undefined) return refused("peer_malformed");
  const accepted = await peer.hello(body.nonce, body.report);
  if (!accepted.ok) return refused(accepted.code);
  const advertised = state.advertisedMaxBodyBytes?.();
  return aciJson(
    200,
    // The entry sends `client_class`, and trusts this VM's accounts to refuse clients, only after this word.
    { entry: accepted.entry, not_after_ms: accepted.notAfterMs, [STACK_CAPABILITY_ACCEPTED_CLIENTS]: true, ...(advertised === undefined ? {} : { max_body_bytes: advertised }) },
    state.keysetDigest,
  );
}

/** The debug store's capture of a backend call (docs/design/relay-debug-sharing.md §2), when this VM can share one. */
function debugCapture(state: LaneProcessState, env: LaneEnv, cfg: GatewayConfig): { readonly debug?: (call: CapturedCallInput) => void } {
  const store = stackDebugOf(state, env as LaneEnv & Readonly<Record<string, unknown>>, cfg);
  return store === null || store.relayKey === null ? {} : { debug: (call) => store.capture(call) };
}

function debugRefusal(code: PeerDebugRefusalCode): Response {
  return new Response(encodePeerDebugRefusal(code), { status: PEER_DEBUG_REFUSAL_STATUS[code], headers: { "content-type": "application/json", "cache-control": "no-store" } });
}

function methodNotAllowed(state: LaneProcessState, allow: string): Response {
  return aciJson(405, { error: "METHOD_NOT_ALLOWED" }, state.keysetDigest, { allow });
}
