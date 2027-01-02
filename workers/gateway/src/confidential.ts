/**
 * Confidential serving (`Preference.confidential`, a model name ending in `:confidential`): the request goes to an
 * endpoint Gray marked `attested_upstream` whose machines the entry verified over the `fides-cvm/v1` path, or nowhere.
 *
 * Two gates, either of which is enough alone:
 *  1. the view (`confidentialView`): serveModel reads a snapshot that holds those routes and no other, so candidates,
 *     translation targets, price anchors, pins and fallbacks cannot name another route;
 *  2. the send (`confidentialSendRefusal`): openAttempt asks the decision table for every route, before a peer, a relay
 *     account or a key is used.
 */
import { ApiError } from "@gray/errors";
import { type Json, get, isArray, isObject } from "@gray/json";
import { type AttestedDecisionOutcome, type AttestedProtocolMode, type AttestedVerificationMode, decideAttestedUpstream } from "@gray/lane-wire";
import { type Protocol, Refusal, checkRequest, holdsRemoteImage } from "@gray/protocol";
import { refusalError } from "@gray/translation";
import { ATTESTED_UPSTREAM_RETRY_AFTER_S, ATTESTED_UPSTREAM_UNAVAILABLE } from "./dispatcher.ts";
import { isAttestedRequiredRoute } from "./lane/hooks.ts";
import type { LaneAttestedUpstreams, LaneFidesUpstreams } from "./lane/types.ts";
import type { PreferenceSource } from "./preference.ts";
import type { AttemptRecord } from "./sinks.ts";
import type { GatewaySnapshot, RouteRecord } from "./snapshot.ts";

/** What a refusal made before anything was sent may promise. An error after the send must not say it. */
export const NOT_SENT = "You were not charged, and the request was not sent anywhere else.";

/**
 * `error` without the word that nothing was sent, once an attempt of the request may have been: a later model of the list
 * can be refused after an earlier one's machine had the text, and the last refusal is the answer. An attempt that ended
 * as `connect` left nothing outside the entry (send.ts); any other, or one that does not say, may have.
 */
export function toldAfter(attempts: readonly Pick<AttemptRecord, "retryClass">[], error: ApiError): ApiError {
  return attempts.every((a) => a.retryClass === "connect") || error.ownMessage?.includes(NOT_SENT) !== true ? error : error.withMessage(error.ownMessage.replace(NOT_SENT, "You were not charged."));
}

type Fides = Pick<LaneFidesUpstreams, "isFidesRoute"> | undefined;

interface Kept {
  /** The marked routes' endpoints on the fides path when `view` was made. */
  readonly key: string;
  readonly view: GatewaySnapshot;
}
const kept = new WeakMap<GatewaySnapshot, Kept>();
const views = new WeakSet<GatewaySnapshot>();

function serves(route: RouteRecord, fides: Fides): boolean {
  return route.attestedUpstream === true && route.auth !== "lane_relay" && fides?.isFidesRoute(route.endpointId) === true;
}

/**
 * `snapshot` with the marked routes on the fides path alone, public and reserved; everything else of it stays, so a
 * supplier or a model Gray knows is still known. One object as long as the same endpoints are on the path: a permit
 * holds for the snapshot object it was made with (route-admission.ts), and the caches of translate.ts and preference.ts
 * go by object. The registry decides on every call, since it changes without a new snapshot and is empty after a boot.
 */
export function confidentialView(snapshot: GatewaySnapshot, fides: Fides): GatewaySnapshot {
  if (views.has(snapshot)) return snapshot;
  const routes = snapshot.routes.filter((r) => serves(r, fides));
  const poolRoutes = snapshot.poolRoutes?.filter((r) => serves(r, fides));
  const key = [...new Set([...routes, ...(poolRoutes ?? [])].map((r) => r.endpointId))].sort().join("\n");
  const held = kept.get(snapshot);
  if (held !== undefined && held.key === key) return held.view;
  const view: GatewaySnapshot = { ...snapshot, routes, ...(poolRoutes === undefined ? {} : { poolRoutes }) };
  views.add(view);
  kept.set(snapshot, { key, view });
  return view;
}

export function isConfidentialView(snapshot: object | null): boolean {
  return snapshot !== null && views.has(snapshot as GatewaySnapshot);
}

/**
 * Whether no request read through `snapshot` may be translated onto `route` for its mark or its anchored host: always,
 * except inside a confidential view, whose requests asked for such a route.
 */
export function barredFromTranslation(
  snapshot: object | null,
  route: Pick<RouteRecord, "auth" | "baseUrl" | "attestedUpstream">,
  attestedUpstreams?: Pick<LaneAttestedUpstreams, "isAttestedRoute">,
): boolean {
  return !isConfidentialView(snapshot) && isAttestedRequiredRoute(route, attestedUpstreams);
}

/** The decision table's mode of a request. */
export function attestedMode(preference: { readonly confidential: boolean }): AttestedVerificationMode {
  return preference.confidential ? "required" : "optional";
}

/**
 * Why a confidential request must not go to `route`, as the reason the route is passed over with; null when the route
 * takes the fides path, whose own preparation decides next. The table is asked with an upstream nobody verified: its
 * `required` rows allow none.
 */
export function confidentialSendRefusal(input: { readonly takesFides: boolean; readonly route: Pick<RouteRecord, "auth" | "attestedUpstream">; readonly protocolMode: AttestedProtocolMode }): `attested_${AttestedDecisionOutcome}` | null {
  if (input.takesFides) return null;
  const kind = input.route.auth === "lane_relay" ? "lane_relay" : input.route.attestedUpstream === true ? "attested" : "direct";
  return `attested_${decideAttestedUpstream("required", kind, input.protocolMode, "unverified", "unpinned").outcome}`;
}

/**
 * What a confidential request for `model` is told when the view leaves it nothing to route: 503 to try again while Gray
 * has a marked endpoint of the model whose machines it cannot use now (its check holds it, or the entry has not verified
 * one since it started), 400 when no confidential provider sells the model. Null when a route is there, and for a model
 * Gray does not know at all, which keeps its own answer.
 */
export function confidentialUnserved(full: GatewaySnapshot, view: GatewaySnapshot, model: string): ApiError | null {
  if (view.routes.some((r) => r.model === model && r.availabilityDown !== true)) return null;
  const marked = (r: RouteRecord): boolean => r.model === model && r.attestedUpstream === true;
  if (view.routes.some(marked) || full.routes.some(marked)) return confidentialUnavailable();
  if (!full.routes.some((r) => r.model === model) && full.mapped?.some((m) => m.model === model) !== true) return null;
  return new ApiError(400, "routing_filter_excluded_all").withMessage(`No confidential provider serves \`${model}\`. Choose a model listed with \`:confidential\`, or ask for it without confidential serving. ${NOT_SENT}`);
}

export function confidentialUnavailable(): ApiError {
  return new ApiError(503, ATTESTED_UPSTREAM_UNAVAILABLE)
    .withMessage(`No confidential machine of this model could be verified just now. Try again in ${ATTESTED_UPSTREAM_RETRY_AFTER_S.toString()} seconds. ${NOT_SENT}`)
    .withRetryAfter(ATTESTED_UPSTREAM_RETRY_AFTER_S);
}

/**
 * 503 when a machine's answer was refused after it had the request (its pin ran out or was withdrawn meanwhile). The
 * request ends there: a second machine would leave the customer a clean receipt and no word of the first. It was
 * verified when the text went out, so this says what happened instead of `NOT_SENT`.
 */
export function confidentialAnswerRefused(): ApiError {
  return new ApiError(503, ATTESTED_UPSTREAM_UNAVAILABLE).withMessage(
    "The request reached a confidential machine that was verified when it was sent, but whose check no longer held when it answered, so Gray refused the answer. You were not charged. Send the request again if you want another machine to take it.",
  );
}

/** The APIs a client can ask for confidential serving on. */
export const CONFIDENTIAL_APIS: readonly Protocol[] = ["open_ai_chat", "open_ai_responses", "anthropic_messages"];

const invalid = (message: string): ApiError => new ApiError(400, "routing_invalid").withMessage(`${message} ${NOT_SENT}`);

/** 400 for model names that ask for two things at once (`takeTags`): a list with and without the suffix, or both suffixes. */
export function confidentialNamesRefusal(confidential: readonly boolean[] | undefined, nitro: readonly boolean[] | undefined): ApiError | null {
  if (confidential === undefined) return null;
  if (confidential.includes(false)) return invalid("`models` mixes names with and without `:confidential`, so a fallback could leave confidential serving. Give every name the suffix, or none.");
  if (nitro !== undefined) return invalid("A model name cannot carry both `:confidential` and `:nitro`. Keep one of them.");
  return null;
}

/** An API that has no confidential serving, whichever way the request, its key or its workspace asked for it. */
export function confidentialApiRefusal(): ApiError {
  return invalid("Confidential serving is available on Chat Completions, Responses and Messages. If this request did not ask for it, a default of your API key or workspace did.");
}

export function confidentialCountRefusal(): ApiError {
  return invalid("Token counting is not available with confidential serving: no confidential provider offers it. Clients that only estimate can go on without the count.");
}

/**
 * 400 for a confidential request that cannot be served so, before its routes are read or anything is held; null when it
 * can go on. `trustSources`: the levels that ask for trusted hosts, which leave attested routes out.
 */
export function confidentialRequestRefusal(input: {
  readonly atEntry: boolean;
  /** The request came through Gray's API address, where its TLS ended outside the entry. */
  readonly viaApi: boolean;
  readonly protocol: Protocol;
  readonly trustSources: readonly PreferenceSource[];
  /** The body, or null when it was not read whole; `bytes` is its size. */
  readonly body: Json | null;
  readonly bytes: number;
  readonly limitBytes: number;
}): ApiError | null {
  if (!CONFIDENTIAL_APIS.includes(input.protocol)) return confidentialApiRefusal();
  if (!input.atEntry || input.viaApi) return invalid("Confidential serving needs a connection that ends inside Gray's confidential entry. Send the request to the entry's own address.");
  if (input.trustSources.length > 0) {
    const where = input.trustSources.map((s) => (s === "request" ? "this request" : s === "key" ? "your API key" : "your workspace")).join(" and ");
    return invalid(`Trusted hosts, set by ${where}, and confidential serving exclude each other: a trusted host is a vendor's own API. Keep one of them.`);
  }
  if (input.body === null) return invalid(`A confidential request may hold at most ${input.limitBytes.toString()} bytes, and this one holds ${input.bytes.toString()}. Send a smaller request.`).withMeta("limit_bytes", BigInt(input.limitBytes));
  return confidentialBodyRefusal(input.protocol, input.body);
}

/**
 * What `body` states itself, without the earlier turns it names: the entry keeps those sealed, puts them in only once
 * the request's routes are read, and the whole is then checked again (serve-model.ts). `conversation` stays, for the
 * decoder to refuse: no attested upstream holds one. `store: true` is the entry's to serve, never the provider's.
 */
function ownTurn(protocol: Protocol, body: Json): Json {
  if (protocol !== "open_ai_responses" || !isObject(body)) return body;
  const own = { ...body };
  if (get(own, "store") === true) own.store = false;
  const input = get(own, "input");
  const items = isArray(input) ? input.filter((item) => !(isObject(item) && get(item, "type") === "item_reference")) : null;
  if (get(own, "previous_response_id") == null && items?.length === (input as readonly Json[] | undefined)?.length) return own;
  delete own.previous_response_id;
  // A turn may add nothing of its own to the ones it names.
  if (items !== null) own.input = items.length > 0 ? items : [{ role: "user", content: "-" }];
  return own;
}

/** 400 for what a confidential body may not hold, on any of the three APIs: the translation's closed list, and links. */
export function confidentialBodyRefusal(protocol: Protocol, body: Json): ApiError | null {
  const own = ownTurn(protocol, body);
  try {
    checkRequest(protocol, own, undefined);
    if (holdsRemoteImage(protocol, own, undefined)) return invalid("A confidential request cannot name an image by link: whoever fetches it tells the link's host. Send the image itself as a `data:` URL.");
  } catch (error) {
    if (error instanceof Refusal) return refusalError(error);
    throw error;
  }
  return null;
}
