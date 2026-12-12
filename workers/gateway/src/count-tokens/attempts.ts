/**
 * A count's attempt on one route (`CountTokensRun`, count-tokens.ts): which path a route takes, the main gateway's
 * attempt, an entry's endpoint route and an entry's lane relay route.
 */
import { ApiError } from "@gray/errors";
import { type Json, type JsonObject, get, isObject, setMember, toJsonString } from "@gray/json";
import { applyDeclaredChanges, checkOfficialUpstream, type GrayRewriteOp } from "@gray/lane";
import { requestLimit } from "@gray/limits";
import { type BodyLayout, Overlay, countOverlay } from "@gray/protocol";
import type { Preference } from "@gray/routing";
import { bodyTooLarge } from "../body.ts";
import { openCredential } from "../crypto.ts";
import { LANE_POLICY_BODY_MAX_BYTES, STACK_OVER_LIMIT_SKIP, VM_BODY_LIMIT_SOURCE } from "../lane/body-limits.ts";
import { EGRESS_HEADER, bodyHashOf, egressHeader, laneDuplicateKey, laneHeaders, lanePolicyRefused, laneUpstreamOf, officialUpstream, receiptDraft } from "../lane/hooks.ts";
import { LANE_POLICY_LEASE_GRACE_MS, lanePolicyCapacityError } from "../lane/policy-admission.ts";
import { newLaneReceiptId } from "../lane/run-common.ts";
import { applyGeminiCountModelRewrite } from "../lane/standard-api.ts";
import type { LaneDeps, LaneEgress } from "../lane/types.ts";
import type { Route } from "../routes.ts";
import type { CountRoute } from "../route-admission.ts";
import { type UpstreamBody, heldBody, upstreamHeaders } from "../upstream.ts";
import { laneEndpointRoute, laneEndpointKey, stackRoute, runLanePolicy, laneAffinityFor, reportLaneNotSent, flushLaneReports } from "./lane.ts";
import { attemptPeer } from "./peer.ts";
import { countedValue, countUrlOf, laneVendor, laneFailureCode, encoder } from "./pure.ts";
import { skipRoute, sleepMs } from "./record.ts";
import { executeHttpAttempt } from "./send.ts";
import type { CountRunCore, AttemptResult } from "./state.ts";
import { issuerOf } from "./tool-ids.ts";

export async function runRoute(run: CountRunCore, input: {
  readonly route: CountRoute<Route>;
  readonly model: string;
  readonly value: JsonObject;
  readonly received: Uint8Array;
  readonly whole?: boolean;
  readonly layout?: BodyLayout | null;
  readonly collapsed?: ReadonlyMap<string, Json>;
  readonly statedProvider: boolean;
  readonly statedRouting?: boolean;
  readonly preference: Preference;
  readonly deadline: number;
  readonly attemptIndex: number;
  readonly repeatedConnect: boolean;
}): Promise<AttemptResult> {
  const { route } = input;
  if (run.lane === null) {
    return attemptMain(run, input);
  }
  // A stack route is routed only by an entry (`laneRoutes`): its attempt is the peer hop.
  if (stackRoute(run, route.record)) return attemptPeer(run, input);
  if (route.record.auth === "lane_relay") {
    return attemptLaneRelay(run, input);
  }
  if (laneEndpointRoute(run, route.record)) {
    return attemptLaneEndpoint(run, input);
  }
  skipRoute(run, route, "route_inactive");
  return { kind: "pass" };
}

export async function attemptMain(run: CountRunCore, input: {
  readonly route: CountRoute<Route>;
  readonly model: string;
  readonly value: JsonObject;
  readonly received?: Uint8Array;
  readonly whole?: boolean;
  readonly layout?: BodyLayout | null;
  readonly collapsed?: ReadonlyMap<string, Json>;
  readonly statedProvider?: boolean;
  readonly statedRouting?: boolean;
  readonly deadline: number;
  readonly repeatedConnect: boolean;
}): Promise<AttemptResult> {
  const { route, model, value, deadline, repeatedConnect } = input;
  const master = await run.deps.master();
  const credential = master === null ? null : await openCredential(master, route.record.endpointId, route.record.credential);
  if (run.presence.gone) {
    return { kind: "stop", stage: "routes", error: new ApiError(499, "client_cancelled") };
  }
  if (credential === null) {
    skipRoute(run, route, "route_inactive");
    return { kind: "pass" };
  }

  const targetUrl = countUrlOf(run.protocol, route.record.url);
  if (targetUrl === null) {
    skipRoute(run, route, "invalid_native_mapping");
    return { kind: "pass" };
  }

  let restored = 0;
  let unvouched = false;
  let restoredPairs: readonly (readonly [string, string])[] = [];
  let payload: Uint8Array | UpstreamBody;
  let payloadLength: number;

  if (input.whole !== false || input.layout === null || input.layout === undefined || input.received === undefined) {
    // End-user identifiers never reach the provider (docs/api-provider-standard.en.md 2.3): Anthropic's
    // `metadata.user_id` is taken out, and `metadata` with it when it held nothing else, as on generation.
    const cloned = new Overlay().withoutEndUserIds(run.protocol, value).apply(value) as JsonObject;
    const overlay = countOverlay(run.protocol, cloned, route.record.upstreamModel);
    if (overlay !== undefined) {
      setMember(cloned, overlay[0], overlay[1]);
    }
    if (run.toolIds !== null) {
      run.toolIds.startAttempt();
      const issuer = await issuerOf(run, route.record, credential);
      if (run.presence.gone) {
        return { kind: "stop", stage: "routes", error: new ApiError(499, "client_cancelled") };
      }
      const change = run.toolIds.forAttempt(issuer, run.protocol);
      if (change.value !== null) {
        change.value(countedValue(run.protocol, cloned));
      }
      const rec = run.toolIds.record();
      restored = rec?.restored ?? 0;
      unvouched = run.toolIds.sentUnvouched;
      restoredPairs = run.toolIds.restoredPairs;
    }
    const bytes = encoder.encode(toJsonString(cloned));
    payload = bytes;
    payloadLength = bytes.length;
  } else {
    // Tier B zero-AST streaming splice: avoids serializing large conversation arrays in a 128 MiB Worker isolate.
    let toolChange: ReturnType<NonNullable<CountRunCore["toolIds"]>["forAttempt"]> | undefined;
    if (run.toolIds !== null) {
      run.toolIds.startAttempt();
      const issuer = await issuerOf(run, route.record, credential);
      if (run.presence.gone) {
        return { kind: "stop", stage: "routes", error: new ApiError(499, "client_cancelled") };
      }
      toolChange = run.toolIds.forAttempt(issuer, run.protocol);
      const rec = run.toolIds.record();
      restored = rec?.restored ?? 0;
      unvouched = run.toolIds.sentUnvouched;
      restoredPairs = run.toolIds.restoredPairs;
    }
    const overlay = new Overlay().withoutEndUserIds(run.protocol, value);
    if (input.collapsed !== undefined) {
      for (const [k, v] of input.collapsed) overlay.set(k, v);
    }
    if (input.statedProvider === true) overlay.remove("provider");
    if (input.statedRouting === true) overlay.remove("routing");
    if (run.protocol === "anthropic_messages") {
      overlay.set("model", route.record.upstreamModel);
    }
    const spliced = heldBody({ bytes: input.received, value, duplicateKeys: false }, input.layout, overlay, undefined, toolChange);
    payload = spliced;
    payloadLength = spliced.length;
  }

  if (restored > 0 && payloadLength > Number(requestLimit(run.protocol))) {
    skipRoute(run, route, "request_body_limit");
    return {
      kind: "oversized",
      error: new ApiError(413, "request_body_limit").withMeta("limit_bytes", requestLimit(run.protocol)).withMeta("limit_source", "restored tool-call ids exceeded the API request limit"),
    };
  }

  const headers = upstreamHeaders(run.protocol, route.record, credential, run.request.headers);
  if (!(payload instanceof Uint8Array)) headers.set("content-length", String(payloadLength));
  return executeHttpAttempt(run, {
    route,
    model,
    url: targetUrl,
    headers,
    bodyBytes: payload,
    fetcher: run.io.fetch,
    deadline,
    unvouched,
    restoredPairs,
    repeatedConnect,
    laneContext: null,
  });
}

export async function attemptLaneEndpoint(run: CountRunCore, input: {
  readonly route: CountRoute<Route>;
  readonly model: string;
  readonly value: JsonObject;
  readonly received: Uint8Array;
  readonly statedProvider: boolean;
  readonly deadline: number;
  readonly repeatedConnect: boolean;
}): Promise<AttemptResult> {
  const lane = run.lane!;
  const { route, model, value, received, statedProvider, deadline, repeatedConnect } = input;
  const credential = await laneEndpointKey(run, route.record, deadline);
  if (run.presence.gone) {
    return { kind: "stop", stage: "routes", error: new ApiError(499, "client_cancelled") };
  }
  if (credential === null) {
    skipRoute(run, route, "route_inactive");
    return { kind: "pass" };
  }
  const targetUrl = countUrlOf(run.protocol, route.record.url);
  if (targetUrl === null) {
    skipRoute(run, route, "invalid_native_mapping");
    return { kind: "pass" };
  }

  let forwarded: Uint8Array;
  let modEvents: readonly Readonly<Record<string, unknown>>[];

  if (run.protocol === "anthropic_messages") {
    const grayOps: GrayRewriteOp[] = [{ op: "set_member", path: "/model", value: route.record.upstreamModel }];
    if (statedProvider) grayOps.push({ op: "remove_member", path: "/provider" });
    // The end-user identifier is a declared removal, as on the lane relay path and on generation.
    const metadata = get(value, "metadata");
    if (isObject(metadata) && Object.hasOwn(metadata, "user_id")) grayOps.push({ op: "remove_member", path: "/metadata/user_id" });
    const applied = applyDeclaredChanges(received, "anthropic_messages", { grayOps, appends: [] });
    if (!applied.ok) {
      return {
        kind: "stop",
        stage: "parse",
        error: applied.code === "duplicate_key" ? laneDuplicateKey() : new ApiError(400, "invalid_json"),
      };
    }
    forwarded = applied.forwarded;
    modEvents = applied.events as unknown as readonly Readonly<Record<string, unknown>>[];
  } else {
    const inner = get(value, "generateContentRequest");
    if (!isObject(inner)) {
      forwarded = received;
      modEvents = [];
    } else {
      const targetModel = `models/${route.record.upstreamModel}`;
      const existingModel = get(inner, "model");
      if (existingModel === targetModel) {
        forwarded = received;
        modEvents = [];
      } else {
        const op =
          existingModel === undefined
            ? ({ op: "insert_member", path: "/generateContentRequest/model", value: targetModel } as const)
            : ({ op: "set_member", path: "/generateContentRequest/model", value: targetModel } as const);
        const applied = applyGeminiCountModelRewrite(received, op);
        if (!applied.ok) {
          return {
            kind: "stop",
            stage: "parse",
            error: applied.code === "duplicate_key" ? laneDuplicateKey() : new ApiError(400, "invalid_json"),
          };
        }
        forwarded = applied.forwarded;
        modEvents = applied.events as unknown as readonly Readonly<Record<string, unknown>>[];
      }
    }
  }

  const headers = upstreamHeaders(run.protocol, route.record, credential, run.request.headers);
  headers.delete(EGRESS_HEADER);
  const draft = receiptDraft({
    modifiedEvents: modEvents,
    policy: null,
    forwardedHash: bodyHashOf(forwarded),
    accountId: null,
    upstreamModel: route.record.upstreamModel,
    upstream: laneUpstreamOf(route.record),
  });

  const endpointFetcher = run.outbound.fetch(lane.endpointFetch!(route.record));
  return executeHttpAttempt(run, {
    route,
    model,
    url: targetUrl,
    headers,
    bodyBytes: forwarded,
    fetcher: endpointFetcher,
    deadline,
    unvouched: false,
    restoredPairs: [],
    repeatedConnect,
    laneContext: { kind: "endpoint", draft },
  });
}

export async function attemptLaneRelay(run: CountRunCore, input: {
  readonly route: CountRoute<Route>;
  readonly model: string;
  readonly value: JsonObject;
  readonly received: Uint8Array;
  readonly statedProvider: boolean;
  readonly deadline: number;
  readonly attemptIndex: number;
  readonly repeatedConnect: boolean;
}): Promise<AttemptResult> {
  const lane = run.lane!;
  const { route, model, value, received, statedProvider, deadline, attemptIndex, repeatedConnect } = input;
  if (run.protocol !== "anthropic_messages") {
    skipRoute(run, route, "invalid_protocol_request");
    return { kind: "pass" };
  }
  const relayId = route.record.lane?.relayId ?? null;
  const targetUrl = countUrlOf(run.protocol, route.record.url);
  const official = checkOfficialUpstream(route.record.url);
  if (relayId === null || targetUrl === null || !official.ok || !officialUpstream(targetUrl)) {
    skipRoute(run, route, "lane_upstream_not_official");
    return { kind: "pass" };
  }

  // 0. WASM relay-policy hard 4 MiB ceiling: skip sealed-credential `lane_relay` routes before
  // invoking synchronous `wasmi`, allowing failover to direct/endpoint or compatible 32 MiB stack routes.
  if (received.length > LANE_POLICY_BODY_MAX_BYTES) {
    skipRoute(run, route, STACK_OVER_LIMIT_SKIP);
    return { kind: "oversized", error: bodyTooLarge(run.protocol, LANE_POLICY_BODY_MAX_BYTES, VM_BODY_LIMIT_SOURCE, received.length) };
  }

  // 1. Relay policy step (cached per (relayId, protocol, model), missing policy passes route).
  if (lane.policies.get(relayId) === undefined) {
    skipRoute(run, route, "lane_policy_missing");
    return { kind: "pass" };
  }
  const policyKey = `${relayId}\u0000${run.protocol}\u0000${model}`;
  let decision = run.lanePolicy.get(policyKey);
  if (decision === undefined) {
    const record = lane.policies.get(relayId);
    if (record === undefined) {
      skipRoute(run, route, "lane_policy_missing");
      return { kind: "pass" };
    }
    let release: (() => void) | null = null;
    if (lane.policyAdmission !== undefined) {
      const granted = await lane.policyAdmission.acquire({
        keyId: run.key?.keyId ?? "anonymous",
        now: run.deps.clock,
        sleep: (ms: number) => sleepMs(run, ms),
        signal: run.request.signal,
        leaseMs: lane.timing.policyStepMs + LANE_POLICY_LEASE_GRACE_MS,
        deadlineMs: deadline,
      });
      if (!granted.ok) {
        if (granted.aborted) return { kind: "stop", stage: "routes", error: new ApiError(499, "client_cancelled") };
        return { kind: "stop", stage: "routes", error: lanePolicyCapacityError(granted.scope, granted.retryAfterSeconds) };
      }
      release = granted.release;
    }
    let running: ReturnType<typeof runLanePolicy>;
    try {
      running = runLanePolicy(run, lane, relayId, run.protocol, model, received);
    } catch (error) {
      release?.();
      throw error;
    }
    if (running === null) {
      release?.();
      skipRoute(run, route, "lane_policy_missing");
      return { kind: "pass" };
    }
    decision = release === null ? running : running.finally(release);
    run.lanePolicy.set(policyKey, decision);
  }
  const policyAnswer = await decision;
  if (!policyAnswer.allow) {
    run.laneDraft = receiptDraft({
      modifiedEvents: [],
      policy: policyAnswer.outcome,
      forwardedHash: null,
      accountId: null,
      upstreamModel: route.record.upstreamModel,
      upstream: laneUpstreamOf(route.record),
    });
    run.winningReceipt = "lane";
    run.laneReceiptId ??= newLaneReceiptId();
    return { kind: "stop", stage: "routes", error: lanePolicyRefused() };
  }
  if (run.presence.gone) {
    return { kind: "stop", stage: "routes", error: new ApiError(499, "client_cancelled") };
  }
  if (run.deps.clock() >= deadline) {
    skipRoute(run, route, "deadline_exceeded");
    return { kind: "pass" };
  }

  // 2. Scheduler pick (inputTokens: 0n, stream: false).
  const vendor = laneVendor(official.vendor);
  const affinity = laneAffinityFor(run, relayId);
  let picked: Awaited<ReturnType<ReturnType<LaneDeps["schedulers"]>["pickFor"]>> | null = null;
  try {
    for (let tries = 0; tries < 2; tries++) {
      picked = await lane.schedulers(relayId).pickFor({
        vendor,
        model: route.record.upstreamModel,
        inputTokens: 0n,
        stream: false,
        attempt: BigInt(attemptIndex),
        previous: run.lanePrevious.get(relayId) ?? [],
        ...(affinity === undefined ? {} : { affinity }),
      });
      if (run.presence.gone) break;
      if (picked.kind !== "retry_after" || tries === 1) break;
      const waitMs = Math.min(Number(picked.retry_after_ms), 250);
      await sleepMs(run, waitMs);
      if (run.presence.gone) break;
    }
  } catch (error) {
    flushLaneReports(run, relayId);
    if (run.presence.gone) {
      return { kind: "stop", stage: "routes", error: new ApiError(499, "client_cancelled") };
    }
    skipRoute(run, route, `lane_account_unavailable:${laneFailureCode(error)}`);
    return { kind: "pass" };
  }
  if (run.presence.gone) {
    if (picked !== null && picked.kind === "account") {
      reportLaneNotSent(run, relayId, picked.account_id, picked.request_ref);
    } else {
      flushLaneReports(run, relayId);
    }
    return { kind: "stop", stage: "routes", error: new ApiError(499, "client_cancelled") };
  }
  if (picked === null || picked.kind !== "account") {
    flushLaneReports(run, relayId);
    skipRoute(run, route, "lane_account_unavailable:lane_no_account");
    return { kind: "pass" };
  }

  let auth: { readonly headers: Readonly<Record<string, string>>; readonly egress?: LaneEgress };
  try {
    auth = lane.credentials.upstreamAuth(picked.account_id, run.deps.clock(), relayId);
  } catch (error) {
    reportLaneNotSent(run, relayId, picked.account_id, picked.request_ref);
    skipRoute(run, route, `lane_account_unavailable:${laneFailureCode(error)}`);
    return { kind: "pass" };
  }

  // 3. Apply declared rewrites + appends.
  const grayOps: GrayRewriteOp[] = [{ op: "set_member", path: "/model", value: route.record.upstreamModel }];
  if (statedProvider) grayOps.push({ op: "remove_member", path: "/provider" });
  const metadata = get(value, "metadata");
  if (isObject(metadata) && Object.hasOwn(metadata, "user_id")) {
    grayOps.push({ op: "remove_member", path: "/metadata/user_id" });
  }
  const applied = applyDeclaredChanges(received, "anthropic_messages", { grayOps, appends: policyAnswer.appends });
  if (!applied.ok) {
    reportLaneNotSent(run, relayId, picked.account_id, picked.request_ref);
    if (applied.code === "position_protocol" || applied.code === "invalid_text" || applied.code === "append_shape") {
      run.laneDraft = receiptDraft({
        modifiedEvents: [],
        policy: {
          type: "relay_policy.refused",
          moduleSha256: policyAnswer.outcome.moduleSha256,
          policyVersion: policyAnswer.outcome.policyVersion,
          reasonCode: "policy_unavailable",
        },
        forwardedHash: null,
        accountId: null,
        upstreamModel: route.record.upstreamModel,
        upstream: laneUpstreamOf(route.record),
      });
      run.winningReceipt = "lane";
      run.laneReceiptId ??= newLaneReceiptId();
      return { kind: "stop", stage: "routes", error: lanePolicyRefused() };
    }
    return {
      kind: "stop",
      stage: "parse",
      error: applied.code === "duplicate_key" ? laneDuplicateKey() : new ApiError(400, "invalid_json"),
    };
  }

  const headers = laneHeaders("anthropic_messages", run.request.headers, auth.headers);
  headers.delete(EGRESS_HEADER);
  if (auth.egress !== undefined) headers.set(EGRESS_HEADER, egressHeader(auth.egress));

  const draft = receiptDraft({
    modifiedEvents: applied.events as unknown as readonly Readonly<Record<string, unknown>>[],
    policy: policyAnswer.outcome,
    forwardedHash: bodyHashOf(applied.forwarded),
    accountId: picked.account_id,
    upstreamModel: route.record.upstreamModel,
    upstream: laneUpstreamOf(route.record),
  });

  return executeHttpAttempt(run, {
    route,
    model,
    url: targetUrl,
    headers,
    bodyBytes: applied.forwarded,
    fetcher: run.io.fetch,
    deadline,
    unvouched: false,
    restoredPairs: [],
    repeatedConnect,
    laneContext: {
      kind: "relay",
      draft,
      relayId,
      accountId: picked.account_id,
      requestRef: picked.request_ref,
    },
  });
}
