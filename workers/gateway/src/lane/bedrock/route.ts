/**
 * An entry's endpoint attempt at an Amazon Bedrock route (the Bedrock design adjustments, sections 2 and 3, ruled
 * 2026-12-15): the route is a native `open_ai_responses` route whose base URL is a Bedrock runtime host
 * (`upstreamDialect(baseUrl)`, @gray/snapshot, derived at read time and never stored). Its attempt differs from any other
 * Responses route's in four places only, all here:
 *
 * - the URL: `<host>/model/<upstream model encoded once>/converse` or `/converse-stream` (`bedrockUrl`);
 * - the headers: the provider's key as a Bearer token, JSON, and the event-stream Accept for a stream; none of the
 *   client's headers, which are OpenAI's and mean nothing to Bedrock (`bedrockHeaders`);
 * - the body: the Converse encoding of the Responses body Gray would forward anywhere else (@gray/lane
 *   `encodeConverseV1`), with its `request.dialect` receipt event (`bedrockForwarded`);
 * - the answer: Converse back into Responses bytes before the trust gate, the relay and the settlement read it
 *   (`bedrockAnswer`), and an error answer as a Responses error the classifier reads (`bedrockError`).
 *
 * Bedrock routes are served at the entry alone (F21). On main the API Worker answers every model request 410
 * `served_at_lane` (client-content.ts), and the adapter runs only in the entry, so a Bedrock route met anywhere else
 * (the API Worker's own run of the console's model check, a lane without the entry's endpoint table) is passed over
 * before its key is opened (`BEDROCK_LANE_ONLY`, inference/send.ts).
 */
import { requestDialectEvent } from "@gray/attest";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { GRAY_BEDROCK_CONVERSE_V1, bedrockModelCommitment, encodeConverseV1 } from "@gray/lane";
import { bedrockHost, bedrockModelKind, bedrockModelSegment, upstreamDialect } from "@gray/snapshot";
import { EGRESS_HEADER, EGRESS_OWN_HEADER } from "../hooks.ts";
import { type AnswerContext, type BedrockAnswerCode, converseJsonAnswer, converseStreamAnswer } from "./answer.ts";

/** Why a Bedrock route was passed over without an attempt: met outside the entry's endpoint attempts. */
export const BEDROCK_LANE_ONLY = "bedrock_lane_only";
/** Why a Bedrock route was passed over: the request uses something the Converse encoder refuses (its param is logged). */
export const BEDROCK_REQUEST_UNSUPPORTED = "bedrock_request_unsupported";
/** Why a Bedrock route was passed over: no commitment salt came with the endpoint's key (a console or bridge from before it). */
export const BEDROCK_COMMITMENT_UNAVAILABLE = "bedrock_commitment_unavailable";
/** Why a Bedrock route was passed over: one of the attempt's receipt events would carry its upstream model. */
export const BEDROCK_RECEIPT_NAMES_MODEL = "bedrock_receipt_names_model";

/** Whether any of `events` holds `upstreamModel` anywhere in its members: a receipt that would name the ARN. */
export function receiptNames(events: readonly Readonly<Record<string, unknown>>[], upstreamModel: string): boolean {
  return events.some((event) => JSON.stringify(event, (_key, value: unknown) => (typeof value === "bigint" ? value.toString() : value)).includes(upstreamModel));
}

/** Whether a route's base URL names a Bedrock runtime host (its dialect is `bedrock_converse`). */
export function bedrockRoute(route: { readonly baseUrl: string }): boolean {
  return upstreamDialect(route.baseUrl) === "bedrock_converse";
}

/**
 * The URL of a Bedrock attempt, or null when the route's upstream model is neither a profile ARN of the host's region
 * nor a model id (the console refuses such a mapping; one in a snapshot is not sent). The model is encoded once
 * (`bedrockModelSegment`), the one form the entry's and egress's path checks let through.
 */
export function bedrockUrl(route: { readonly baseUrl: string; readonly upstreamModel: string }, stream: boolean): string | null {
  const host = bedrockHost(route.baseUrl);
  if (host === null || bedrockModelKind(route.upstreamModel, host.region) === null) return null;
  return `${new URL(route.baseUrl).origin}/model/${bedrockModelSegment(route.upstreamModel)}/${stream ? "converse-stream" : "converse"}`;
}

/** The headers of a Bedrock attempt: the key, JSON, and what the answer is. No client header and no egress control header. */
export function bedrockHeaders(credential: string, stream: boolean): Headers {
  const headers = new Headers();
  headers.set("authorization", `Bearer ${credential}`);
  headers.set("content-type", "application/json");
  headers.set("accept", stream ? "application/vnd.amazon.eventstream" : "application/json");
  headers.delete(EGRESS_HEADER);
  return headers;
}

/** The Converse body of one attempt and its receipt event, or the field it cannot carry. */
export type BedrockForwarded =
  | { readonly ok: true; readonly bytes: Uint8Array; readonly event: Readonly<Record<string, unknown>> }
  | { readonly ok: false; readonly code: string; readonly param: string };

/**
 * The bytes a Bedrock attempt sends for the Responses body `responses` (what any other Responses route would be sent),
 * and its `request.dialect` event, which goes after the attempt's `request.modified` events. The receipt's forwarded
 * hash is the hash of these bytes; its `upstream.verified.model_id` is Gray's model id, and the upstream model is
 * named by its salted commitment only (option (a) of the design adjustments, section 7, ruled 2026-12-15).
 */
export function bedrockForwarded(responses: Uint8Array, route: { readonly upstreamModel: string }, salt: Uint8Array): BedrockForwarded {
  const encoded = encodeConverseV1(responses);
  if (!encoded.ok) return { ok: false, code: encoded.code, param: encoded.param };
  // Keyed by the endpoint's commitment salt, which the console derives from Gray's master key and seals to the entry
  // beside the key, so the commitment cannot be searched from the account number and survives key rotation (the owner's
  // ruling of 2026-12-15).
  const commitment = bedrockModelCommitment(route.upstreamModel, salt);
  const event = requestDialectEvent({ dialect: "bedrock_converse", dropped: encoded.dropped, upstreamModelCommitment: commitment, declaredIn: GRAY_BEDROCK_CONVERSE_V1 });
  return { ok: true, bytes: encoded.bytes, event };
}

/**
 * A 2xx Bedrock answer as the Responses answer the rest of the gateway reads: a stream for a streamed request, JSON for
 * a buffered one. Its body is a transform of the provider's body (answer.ts): it owns no cancel, so the relay's
 * read-on after a client left, and the relay's cancel, work as on every route.
 */
export function bedrockAnswer(
  response: Response,
  stream: boolean,
  context: AnswerContext & { readonly maxBytes: number; readonly onRefused?: (code: BedrockAnswerCode, message: string) => void },
): Response {
  const source = response.body ?? new ReadableStream<Uint8Array>({ start: (c) => c.close() });
  const headers = new Headers({ "content-type": stream ? "text/event-stream" : "application/json" });
  const body = stream ? converseStreamAnswer(source, { ...context, maxFrameBytes: context.maxBytes }) : converseJsonAnswer(source, context);
  return new Response(body, { status: response.status, headers });
}

/** The error types Bedrock names in `x-amzn-ErrorType`, and the answer the classifier reads. The body is not read. */
const ERRORS: Readonly<Record<string, { readonly status: number; readonly type: string; readonly code: string }>> = {
  // 429: the (endpoint, model) cools down, as every route's 429 does; nothing else of the account is touched.
  ThrottlingException: { status: 429, type: "rate_limit_error", code: "rate_limit_exceeded" },
  ServiceQuotaExceededException: { status: 429, type: "rate_limit_error", code: "rate_limit_exceeded" },
  // Bedrock answers 429 for a model still loading. It is no rate limit: as a 503 it is the upstream's failure, which
  // the attempt's failover retries within the request's attempt cap, and it does not lower the route's rank (F17).
  ModelNotReadyException: { status: 503, type: "server_error", code: "model_not_ready" },
  // 424 and 408: the model failed or timed out. An upstream failure, not charged, never the client's error (F17).
  ModelErrorException: { status: 502, type: "server_error", code: "upstream_model_error" },
  ModelStreamErrorException: { status: 502, type: "server_error", code: "upstream_model_error" },
  ModelTimeoutException: { status: 504, type: "server_error", code: "upstream_timeout" },
  // 401 and 403: the key. They carry the supplier error contract's `credential_refused` (docs/supplier-error-codes.md),
  // which rests the whole endpoint (@gray/errors `contractCause`, cause `auth`) and alerts, as F17 asks. Without it a
  // 403 rests nothing: the message is Gray's own fixed text, which carries none of the refusal words `readRest` reads.
  AccessDeniedException: { status: 403, type: "permission_error", code: "credential_refused" },
  UnrecognizedClientException: { status: 401, type: "authentication_error", code: "credential_refused" },
  ExpiredTokenException: { status: 401, type: "authentication_error", code: "credential_refused" },
  ValidationException: { status: 400, type: "invalid_request_error", code: "invalid_request" },
  ResourceNotFoundException: { status: 404, type: "not_found_error", code: "model_not_found" },
  InternalServerException: { status: 500, type: "server_error", code: "server_error" },
  ServiceUnavailableException: { status: 503, type: "server_error", code: "server_error" },
};

/** The error type an `x-amzn-ErrorType` value names: the part before its first `:` (Bedrock appends a namespace URL). */
function errorType(value: string | null): string | null {
  if (value === null) return null;
  const name = value.split(":")[0]!.trim();
  return /^[A-Za-z]{1,64}$/.test(name) ? name : null;
}

/**
 * A non-2xx Bedrock answer as a Responses error answer, by its error type (F17). The provider's message is not passed on:
 * an AWS message can name the supplier's account or profile, which a receipt and a client never see. An answer egress
 * gave itself (`EGRESS_OWN_HEADER`) is Gray's, never Bedrock's, and stays as it is.
 */
export function bedrockError(response: Response): Response {
  if (response.headers.has(EGRESS_OWN_HEADER)) return response;
  const type = errorType(response.headers.get("x-amzn-errortype"));
  void response.body?.cancel().catch(() => {});
  const known = type === null ? undefined : Object.hasOwn(ERRORS, type) ? ERRORS[type] : undefined;
  const status = known?.status ?? (response.status >= 400 && response.status <= 599 ? response.status : 502);
  const body = {
    error: {
      message: `Amazon Bedrock returned ${type ?? "an error"} (HTTP ${response.status}).`,
      type: known?.type ?? (status >= 500 ? "server_error" : "invalid_request_error"),
      code: known?.code ?? null,
    },
  };
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

const PROFILE_ACCOUNT = /^arn:aws:bedrock:[a-z0-9-]+:([0-9]{12}):application-inference-profile\//;

/**
 * The AWS account a Bedrock route serves from: the 12 digits of its profile ARN, or null for a route that is no Bedrock
 * route or names a model id (whose account the route does not say). One AWS account is one failure domain (the Bedrock
 * design adjustments, section 2 item 6; review F20): a suspended account, a revoked billing source or an account out of
 * quota refuses every profile under it, whichever endpoint or supplier workspace registered it.
 */
export function bedrockAccount(route: { readonly baseUrl: string; readonly upstreamModel: string }): string | null {
  const host = bedrockHost(route.baseUrl);
  if (host === null || bedrockModelKind(route.upstreamModel, host.region) !== "profile_arn") return null;
  return PROFILE_ACCOUNT.exec(route.upstreamModel)?.[1] ?? null;
}

/**
 * The other endpoints' routes in `routes` that serve from `failed`'s AWS account, by endpoint id: the routes an
 * endpoint-wide rest at `failed` also rests. Empty when `failed` names no account.
 */
export function bedrockAccountPeers<R extends { readonly endpointId: string; readonly baseUrl: string; readonly upstreamModel: string }>(routes: readonly R[], failed: R): Map<string, R[]> {
  const peers = new Map<string, R[]>();
  const account = bedrockAccount(failed);
  if (account === null) return peers;
  const accounts = new Set<string>();
  for (const route of routes) {
    if (route.endpointId === failed.endpointId || bedrockAccount(route) !== account) continue;
    accounts.add(route.endpointId);
  }
  // Every route of a peer endpoint: an endpoint's rest covers the endpoint, as the failing endpoint's own does.
  for (const route of routes) {
    if (!accounts.has(route.endpointId)) continue;
    const list = peers.get(route.endpointId);
    if (list === undefined) peers.set(route.endpointId, [route]);
    else list.push(route);
  }
  return peers;
}

/**
 * What a peer's rest says it was filed for (`FiledRest.said`), in place of the refusal the failing endpoint got: the peer's
 * own key was never refused (review of F20a, ruled 2026-12-15).
 */
export const BEDROCK_ACCOUNT_REST_SAID = "rested with its AWS account";

/** The most AWS accounts an isolate remembers refused keys of; the oldest is let go past it. */
export const ACCOUNT_REFUSALS_BOUND = 1024;
/** The most refused keys remembered per account. Two is all `noteRefusedKey` needs; a few more cover keys that expire apart. */
const KEYS_PER_ACCOUNT = 8;

/** A key's identity in memory: SHA-256 of its bytes. Never logged, never leaves the entry. */
export function keyDigest(credential: string): string {
  return bytesToHex(sha256(new TextEncoder().encode(credential)));
}

/**
 * The keys an isolate saw refused per AWS account, each until its own rest ends (ruled 2026-12-15, option (c) of the
 * F20a review). One refused key says that key is dead (expired, rotated in AWS, or missing InvokeModel on its profile),
 * not that its account is: a second, different key of the same account refused while the first is still resting is
 * the account signal that rests the account's other endpoints. Isolate-local, as the server's process-local ranker is:
 * an isolate that saw only one of the two refusals rests nothing more, which is the side that keeps traffic flowing.
 */
export class AccountRefusals {
  readonly #accounts = new Map<string, Map<string, number>>();
  readonly #bound: number;

  constructor(bound: number = ACCOUNT_REFUSALS_BOUND) {
    this.#bound = bound;
  }

  /**
   * Notes that `digest` (a key of `account`) was refused at `nowMs` with its rest ending at `untilMs`, and answers whether
   * another key of the account is refused now too: two or more different keys whose rests have not ended.
   */
  noteRefusedKey(account: string, digest: string, nowMs: number, untilMs: number): boolean {
    let keys = this.#accounts.get(account);
    if (keys === undefined) {
      if (this.#accounts.size >= this.#bound) this.#accounts.delete(this.#accounts.keys().next().value!);
      keys = new Map();
    } else {
      this.#accounts.delete(account);
    }
    this.#accounts.set(account, keys);
    for (const [key, until] of keys) if (until <= nowMs) keys.delete(key);
    keys.set(digest, Math.max(keys.get(digest) ?? 0, untilMs));
    while (keys.size > KEYS_PER_ACCOUNT) keys.delete(keys.keys().next().value!);
    return keys.size >= 2;
  }
}

/** The isolate's memory of refused Bedrock keys (`AccountRefusals`); a test gives its own through the request's deps. */
export const isolateAccountRefusals = new AccountRefusals();
