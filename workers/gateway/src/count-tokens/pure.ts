/** The count's pure helpers (`CountTokensRun`, count-tokens.ts): the counted request, the count URL, bounded reads of an
 * answer and the small mappings the attempts share. */
import { countOnce, type CountResult } from "@gray/account";
import { ApiError, ERROR_BODY_LIMIT, noCountStatus } from "@gray/errors";
import { type Json, type JsonObject, get, parseStrictBytes } from "@gray/json";
import type { LaneStackVendor, OfficialVendor } from "@gray/lane";
import { EGRESS_CHECK_FAILED_CODE, EGRESS_RESTORED_MEDIA_CODE, PEER_GATE_REFUSED, PEER_PLAN_CODES, type PeerEndDto, type PeerHeadDto, type RouteAttemptCode } from "@gray/lane-wire";
import { countReply, countUpstreamPath, type Protocol } from "@gray/protocol";
import type { AttemptDecliner, StackTrace } from "@gray/request-index";
import type { KeyRateCount } from "../key-rate.ts";
import type { LaneFailureCode } from "../lane/dispatch-reasons.ts";
import { LANE_CONNECTOR_CODES, LANE_SAFE_SKIP_REASONS } from "../lane/hooks.ts";
import { declineStatusOf } from "../inference/peer-end.ts";
import { CLIENT_NOT_ACCEPTED } from "../routes.ts";
import type { PeerOutcome } from "./state.ts";

export const encoder = new TextEncoder();

/** The request a count body holds: Gemini's `generateContentRequest` when present, else the body itself. */
export function countedValue(protocol: Protocol, body: JsonObject): Json {
  if (protocol === "gemini") {
    const inner = get(body, "generateContentRequest");
    if (inner !== undefined) return inner;
  }
  return body;
}

/** The upstream URL for a count attempt, rewritten from the route's reviewed URL. */
export function countUrlOf(protocol: Protocol, routeUrl: string): string | null {
  try {
    const url = new URL(routeUrl);
    const upPath = countUpstreamPath(protocol, url.pathname);
    if (upPath === undefined) return null;
    url.pathname = upPath;
    return url.toString();
  } catch {
    return null;
  }
}

/** Parses and validates a 2xx count reply strictly, preserving bigint integers. */
export function parseCountReply(protocol: Protocol, bytes: Uint8Array): JsonObject | null {
  try {
    const parsed = parseStrictBytes(bytes);
    return countReply(protocol, parsed) ?? null;
  } catch {
    return null;
  }
}

/** Reads a response body up to `maxBytes` within `deadline`; returns null on overflow, error, or timeout. */
export async function readBoundedWithin(
  response: Response,
  maxBytes: number,
  deadline: number,
  clock: () => number,
  timers: { setTimeout(handler: () => void, ms: number): unknown; clearTimeout(handle: unknown): void },
): Promise<Uint8Array | null> {
  if (response.body === null) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const remaining = deadline - clock();
      if (remaining <= 0) return null;
      let timer: unknown = null;
      const next = await Promise.race([
        reader.read(),
        new Promise<"timeout">((resolve) => {
          timer = timers.setTimeout(() => resolve("timeout"), remaining);
        }),
      ]);
      timers.clearTimeout(timer);
      if (next === "timeout") return null;
      if (next.done) break;
      total += next.value.byteLength;
      if (total > maxBytes) return null;
      chunks.push(next.value);
    }
  } catch {
    return null;
  } finally {
    reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}

/** Reads an error response body up to ERROR_BODY_LIMIT within `until`. */
export async function errorBody(response: Response, until: number, clock: () => number): Promise<Uint8Array> {
  if (response.body === null) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    while (length < ERROR_BODY_LIMIT) {
      let timer: ReturnType<typeof setTimeout> | null = null;
      const next = await Promise.race([
        reader.read(),
        new Promise<"timeout">((resolve) => (timer = setTimeout(() => resolve("timeout"), Math.max(0, until - clock())))),
      ]);
      clearTimeout(timer);
      if (next === "timeout" || next.done) break;
      chunks.push(next.value);
      length += next.value.length;
    }
  } catch {
    // Keep what arrived.
  } finally {
    reader.cancel().catch(() => {});
  }
  const out = new Uint8Array(Math.min(length, ERROR_BODY_LIMIT));
  let at = 0;
  for (const chunk of chunks) {
    const n = Math.min(chunk.length, out.length - at);
    out.set(chunk.subarray(0, n), at);
    at += n;
    if (at >= out.length) break;
  }
  return out;
}

export async function countTokensAtShard(o: KeyRateCount): Promise<CountResult> {
  try {
    return await countOnce({
      locate: o.locate,
      counts: o.counts,
      workspace: o.workspace,
      region: o.region,
      home: o.home,
      keyId: o.keyId,
      requestKey: o.requestId,
      waitMs: o.waitMs,
      ...(o.timers === undefined ? {} : { timers: o.timers }),
    });
  } catch (error) {
    return { ok: false, code: "unavailable", message: error instanceof Error ? error.message : String(error) };
  }
}

/**
 * Who turned a declined count away, by the stack VM's trace of the call: a call of the relay's that egress refused has a
 * record there, and a container that declined by itself left none. No trace, or one with no call of this count (a VM
 * before traces, one cut to its bound), tells neither. Nor does a trace without a record on a route whose accounts limit
 * their clients (`clientLimits`): egress may have refused a call for its client, which leaves none.
 */
export function countDecliner(trace: StackTrace | null, clientLimits: boolean): AttemptDecliner {
  const call = trace?.truncated === false ? trace.calls.at(-1) : undefined;
  if (call === undefined) return "unknown";
  if (call.attempts.length > 0) return "egress";
  return clientLimits ? "unknown" : "container";
}

export function peerEndedOutcome(end: PeerEndDto, head: PeerHeadDto, body: Uint8Array): PeerOutcome {
  if (end.outcome === "not_dialed") {
    return {
      kind: "not_dialed",
      code: end.code ?? "peer_invalid",
      relayStatus: end.relay_status === undefined ? null : Number(end.relay_status),
      declineStatus: declineStatusOf(end).declineStatus ?? null,
      paced: end.decline_retry_after_ms !== undefined,
    };
  }
  if (end.outcome === "vendor_error") {
    const headers: Record<string, string> = {};
    if (head.headers !== undefined) {
      for (const [name, value] of Object.entries(head.headers)) {
        if (value !== undefined) headers[name] = value;
      }
    }
    return { kind: "vendor_error", status: Number(head.status), body, headers };
  }
  return { kind: "relay_failed", code: end.code ?? "peer_invalid" };
}

/**
 * The closed-list code of a failed count's attempt from its supplier's status, in the words a generation attempt's has
 * (sinks.ts `attemptRouteCode`). Readers that judge a route's generation leave counts out (@gray/snapshot
 * `NOT_A_TOKEN_COUNT_SQL`): a provider limits counting apart.
 */
export function countAttemptCode(status: number | null, outcome: string): RouteAttemptCode {
  if (outcome === "invalid_response") return "upstream_answer_defect";
  if (status === null) return "upstream_transport";
  if (status === 429) return "upstream_429";
  if (status >= 500) return "upstream_5xx";
  return status === 401 || status === 402 || status === 403 ? "upstream_auth" : "upstream_refused";
}

/** The most a count waits before it asks a route again. */
export const COUNT_REPEAT_WAIT_MS = 200;

/**
 * Whether a route's failed count may be asked of it again. A count generates nothing and bills nothing, so a second copy
 * costs no one, whatever became of the first. Again: the vendor's or the container's 5xx (`status`), and a hop or a call
 * that broke without an answer (a pooled connection that had died while idle, 2026-12-13). Not again: an answer that
 * would come back the same (a 4xx, a rate limit, no count path), a relay's decline, and what the stack VM or Gray's own
 * check refuses of the request itself.
 */
export function countAgain(failed: { readonly status: number | null; readonly code?: string }): boolean {
  if (failed.status !== null) return failed.status >= 500 && !noCountStatus(failed.status);
  return failed.code === undefined || !COUNT_FINAL_CODES.has(failed.code);
}

/** A hop's codes that a second call would meet again (`countAgain`). */
const COUNT_FINAL_CODES: ReadonlySet<string> = new Set([...PEER_PLAN_CODES, PEER_GATE_REFUSED, EGRESS_CHECK_FAILED_CODE, EGRESS_RESTORED_MEDIA_CODE, "relay_declined", "peer_malformed", "peer_invalid"]);

/** No route that counts answered: 503, which the client's SDK asks again after a second, never the route's own words. */
export const countUnavailable = (): ApiError => new ApiError(503, "count_tokens_unavailable").withRetryAfter(1n);

export function laneVendor(vendor: OfficialVendor): LaneStackVendor {
  return vendor === "chatgpt" ? "chatgpt_codex" : vendor;
}

export function laneFailureCode(error: unknown): LaneFailureCode {
  if (typeof error === "object" && error !== null) {
    const code = (error as { readonly code?: unknown }).code;
    if (typeof code === "string" && (LANE_CONNECTOR_CODES as readonly string[]).includes(code)) return code as LaneFailureCode;
  }
  return "unknown";
}

export function hostOf(url: string): string | null {
  try {
    return new URL(url).host;
  } catch {
    return null;
  }
}

/** Summarizes skipped routes into a closed-list `{ reason: count }` map; unknown strings map fail-closed to `"other"`. */
export function summarizeCountTokenSkips(skipped: readonly { readonly reason: string }[], omitClientNotAccepted: boolean): Record<string, number> {
  const counts: Record<string, number> = {};
  for (const entry of skipped) {
    if (entry.reason === CLIENT_NOT_ACCEPTED) {
      if (omitClientNotAccepted) continue;
      counts[CLIENT_NOT_ACCEPTED] = (counts[CLIENT_NOT_ACCEPTED] ?? 0) + 1;
      continue;
    }
    const key = LANE_SAFE_SKIP_REASONS.has(entry.reason) ? entry.reason : "other";
    counts[key] = (counts[key] ?? 0) + 1;
  }
  return counts;
}
