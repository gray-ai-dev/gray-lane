import { ApiError } from "@gray/errors";
import type { GatewayConfig } from "@gray/config/gateway";
import { compareUtf8, get, type Json } from "@gray/json";
import { LANE_PROTOCOLS } from "@gray/lane";
import { type CanonicalRequest, type Protocol, endpointPath, hasMediaInput, isGeneration, reasoningRequested, structured } from "@gray/protocol";
import { protocolTitle } from "@gray/translation";
import { type ChatCapField, laneServedKey, routeTakesTraffic, routeTierOf } from "@gray/snapshot";
import { isNitroRouteTier, isPriorityRouteTier, type Preference } from "@gray/routing";
import { awaitsMode, laneModel, tierAdmitted } from "./preference.ts";
import { namesOnly, chatFor, type GatewaySnapshot, isVideoOfferRoutable, type ModeCapabilities, type RouteRecord, routeServes, takesTraffic } from "./snapshot.ts";
import { listedIn, suggest } from "./catalog.ts";
import { capable } from "./routes.ts";
import { NO_TRANSLATION, type TranslationRules } from "./translate.ts";

/**
 * What a request for a model without a usable native route is told (crates/gray-gateway/src/
 * model_resolution.rs `unrouted`): a capability no live route of the model proved; a model served
 * through another API, and which; a model that has providers but none verified now; a model whose routes
 * here are all past their traffic limit (`noProviderUndated`); a model only Gray's
 * confidential VM serves, on this API there (`model_at_lane`); or a model Gray does not have, with the listed models
 * most like it (`modelNotFound`).
 *
 * A live route is one that may get traffic (snapshot.ts `takesTraffic`), as routing and the model lists read it.
 */

const NO_PROVIDER_RETRY_SECONDS = 60n;

/**
 * 503 `all_endpoints_in_recovery` for a request that needs what only auto-paused routes of the model proved. The model
 * does support it, and a route comes back as soon as a check of Gray's passes, so the client is told to retry, after as
 * long as `noProvider` says.
 */
function capabilityRecovering(): ApiError {
  return new ApiError(503, "all_endpoints_in_recovery")
    .withMessage("The provider route supporting the requested capability for this model is temporarily unavailable and cooling down before Gray retries it. Retry after the time in `retry-after`.")
    .withRetryAfter(NO_PROVIDER_RETRY_SECONDS);
}

/** The generation APIs, in the order their paths are listed (model_resolution.rs `GENERATION`). */
const GENERATION: readonly Protocol[] = ["open_ai_chat", "open_ai_responses", "anthropic_messages", "gemini"];

/**
 * 503 `no_available_provider` for a model Gray lists (model_resolution.rs `no_provider`). When Gray's confidential VM
 * serves it on the API called (`atLane`, preference.ts `laneModel`), the message says so too; the answer is otherwise the
 * same, `retry-after` and all: this address may serve it again soon.
 */
export function noProvider(model: string, atLane: boolean): ApiError {
  const lane = atLane ? " This model is also served at Gray's main API address (check your API keys page for the base URL)." : "";
  return new ApiError(503, "no_available_provider")
    .withMessage(`No verified provider can serve \`${model}\` right now. Gray re-checks providers continuously; retry in a minute, or choose another model.${lane}`)
    .withMeta("limit_source", "provider_availability")
    .withRetryAfter(NO_PROVIDER_RETRY_SECONDS);
}

/**
 * 503 `no_available_provider` for a model whose unexpired serving routes on the API called are all past a positive
 * release traffic window (snapshot.ts `takesTraffic`: a relay stack still on an older release past its traffic window).
 * No check of Gray's brings such a route back: its provider has to upgrade, and the gateway cannot tell when. So the
 * answer names no time, in its text or in a `retry-after`, where `noProvider` says a minute; the model lists leave the
 * model out meanwhile (catalog.ts `listedIn`). Nothing of the provider or of what keeps it out is said.
 */
export function noProviderUndated(model: string, atLane: boolean): ApiError {
  const lane = atLane ? " This model is also served at Gray's main API address (check your API keys page for the base URL)." : "";
  return new ApiError(503, "no_available_provider")
    .withMessage(`No verified provider can serve \`${model}\` right now, and Gray cannot say when one will. Choose another model, or retry later.${lane}`)
    .withMeta("limit_source", "provider_availability");
}

/**
 * 503 `region_unavailable` naming the workspace's active region restriction and requested model, linked to Workspace
 * settings (`/app/settings/workspace`).
 */
export function regionUnavailableError(model: string, region: string): ApiError {
  const scoped = region !== "" && region !== "any" ? ` (\`${region}\`)` : "";
  return new ApiError(503, "region_unavailable").withMessage(
    `Your workspace's region restriction${scoped} excludes all providers currently serving \`${model}\`. Change your workspace region setting to allow other regions, or choose another model.`,
  );
}

const quoted = (word: string) => `\`${word}\``;

const NITRO_SUFFIX_PROTOCOLS: ReadonlySet<Protocol> = new Set(["open_ai_chat", "open_ai_responses", "anthropic_messages"]);
const PRIORITY_SERVICE_TIER_PROTOCOLS: ReadonlySet<Protocol> = new Set(["open_ai_chat", "open_ai_responses"]);

/**
 * 400 `routing_mode_required` for a model whose routes on the API called all have a tier (docs/utility-routing.md "Tiered
 * routes"), asked by a request that did not opt in via an eligible mechanism for the API and available tiers. A retry
 * without opting in cannot pass, so the answer is no 503.
 */
export function modeRequired(
  model: string,
  protocol?: Protocol,
  routes?: readonly Pick<RouteRecord, "auth" | "tier" | "tag">[],
): ApiError {
  const canNitro =
    (protocol === undefined || NITRO_SUFFIX_PROTOCOLS.has(protocol)) &&
    (routes === undefined || routes.some((r) => isNitroRouteTier(routeTierOf(r))));
  const canPriority =
    (protocol === undefined || PRIORITY_SERVICE_TIER_PROTOCOLS.has(protocol)) &&
    (routes === undefined || routes.some((r) => r.auth !== "lane_relay" && isPriorityRouteTier(routeTierOf(r))));
  const options: string[] = [];
  if (canNitro) options.push(`\`${model}:nitro\``);
  if (canPriority) options.push('`service_tier: "priority"`');
  options.push("the route's 64-character hex reference from GET /api/v1/catalog");
  const how =
    options.length === 1
      ? options[0]!
      : options.length === 2
        ? `${options[0]} or ${options[1]}`
        : `${options.slice(0, -1).join(", ")}, or ${options[options.length - 1]}`;
  return new ApiError(400, "routing_mode_required").withMessage(
    `The model \`${model}\` is only served on opt-in tiered routes. Opt in with ${how}.`,
  );
}

function andList(items: readonly string[]): string {
  if (items.length <= 1) return items.join("");
  return `${items.slice(0, -1).join(", ")} and ${items.at(-1)}`;
}

/** The capability a request carrying images or files needs. */
const IMAGE_INPUT = "image or file input";

/**
 * What a buffered (`stream: false`) request needs of a route: that it does not serve streamed requests only
 * (model_resolution.rs `BUFFERED_ANSWERS`). A combination refusal never names it: a route proves a capability for
 * buffered requests only when it answers them (`chatFor`), so it is never what keeps the other needs apart.
 */
const BUFFERED_ANSWERS = "non-streamed answers";

/**
 * `content_param`: the request field of `protocol` that carries the conversation, images and files
 * included: Gemini's `contents`, the Responses API's `input`, the Chat and Messages APIs' `messages`.
 */
function contentParam(protocol: Protocol): string {
  if (protocol === "gemini") return "contents";
  if (protocol === "open_ai_responses") return "input";
  return "messages";
}

/**
 * 400 `unsupported_capability` when the request needs what no live route proved in the request's mode, alone or
 * together. `protocol` is the client's, whose field carrying the images a refusal of image input names;
 * `imagesElsewhere`, the other paths the model takes images through, named when image input is what
 * no route here proved.
 */
export function missingCapability(model: string, protocol: Protocol, routes: readonly Pick<RouteRecord, "capabilities">[], request: CanonicalRequest, mediaUnknown: boolean, imagesElsewhere: readonly string[]): ApiError | null {
  const images = mediaUnknown || hasMediaInput(request);
  // Each need's `proved` reads the route and the chat capabilities it proved in the request's mode (`chatFor`).
  type Need = { needed: boolean; name: string; param: string; proved: (r: Pick<RouteRecord, "capabilities">, chat: ModeCapabilities) => boolean };
  const needs: Need[] = [
    { needed: request.stream, name: "streaming", param: "stream", proved: (r) => r.capabilities.streaming },
    // A route that serves streamed requests only (decision (a) of 2026-10-23) takes no buffered one. Asked of the
    // routes only when one of them serves streamed requests only: every other route proves it, and a refusal over
    // no route names what the request needs beyond a plain buffered answer, as before.
    { needed: !request.stream && routes.some((r) => r.capabilities.streamedOnly === true), name: BUFFERED_ANSWERS, param: "stream", proved: (r) => r.capabilities.streamedOnly !== true },
    { needed: request.tools.length > 0 || request.hasHostedTools, name: "tool calling", param: "tools", proved: (_, chat) => chat.tools },
    { needed: request.response_format !== null && structured(request.response_format), name: "structured output (JSON schema)", param: "response_format", proved: (_, chat) => chat.structuredOutput },
    { needed: request.reasoning !== null && reasoningRequested(request.reasoning), name: "reasoning", param: "reasoning", proved: (_, chat) => chat.reasoning },
    { needed: images, name: IMAGE_INPUT, param: contentParam(protocol), proved: (_, chat) => chat.vision },
  ];
  const proves = (n: Need, r: Pick<RouteRecord, "capabilities">) => n.proved(r, chatFor(r.capabilities, request.stream));
  const unproved = needs.filter((n) => n.needed && !routes.some((r) => proves(n, r)));
  if (unproved.length > 0) {
    const names = unproved.map((n) => n.name);
    let error = new ApiError(400, "unsupported_capability")
      .withMessage(`No verified provider of \`${model}\` supports ${names.join(" or ")} through this API right now. Send the request without it, or choose another model.`)
      .withParam(unproved[0]!.param)
      .withMeta("capabilities", names)
      .withHelp("models");
    if (names.includes(IMAGE_INPUT) && imagesElsewhere.length > 0) {
      error = error
        .withMessage(
          `No verified provider of \`${model}\` supports ${names.join(" or ")} through this API right now. \`${model}\` takes images through ${imagesElsewhere.join(", ")}. Send the request there or without the images, or choose another model.`,
        )
        .withMeta("paths", [...imagesElsewhere]);
    }
    return error;
  }
  const needed = needs.filter((n) => n.needed && n.name !== BUFFERED_ANSWERS);
  if (needed.length < 2 || routes.some((r) => needed.every((n) => proves(n, r)))) return null;
  const names = needed.map((n) => n.name);
  return new ApiError(400, "unsupported_capability")
    .withMessage(
      `No verified provider of \`${model}\` supports ${andList(names)} together through this API right now: each is supported by some provider, but none supports them all. Send the request without one of them, or choose another model.`,
    )
    .withParam(needed[0]!.param)
    .withMeta("capabilities", names)
    .withMeta("combination", true)
    .withHelp("models");
}

/** Presence of the two Chat Completions output-cap fields on a client body (`max_tokens`, `max_completion_tokens`). */
export interface ChatCapPresence {
  readonly hasMaxTokens: boolean;
  readonly hasMaxCompletionTokens: boolean;
}

/** Reads whether a parsed request body declares `max_tokens` and/or `max_completion_tokens`. */
export function chatCapPresenceOf(body: Json): ChatCapPresence {
  return {
    hasMaxTokens: get(body, "max_tokens") !== undefined,
    hasMaxCompletionTokens: get(body, "max_completion_tokens") !== undefined,
  };
}

/**
 * Whether a Chat Completions route whose verification proved only one output-cap field (`chatCapField`) can carry a
 * confidential-entry body without renaming under `gray-lane-rewrites-v1`.
 */
export function chatCapFieldMatches(capField: ChatCapField | undefined, presence: ChatCapPresence): boolean {
  if (capField === undefined) return true;
  return capField === "max_tokens" ? !presence.hasMaxCompletionTokens : !presence.hasMaxTokens && presence.hasMaxCompletionTokens;
}

/**
 * `missingCapability`-style 400 `unsupported_parameter` when every live Chat Completions route for `model` on the
 * confidential entry rejects the caller's output-cap field without renaming (`chatCapField`). Returns `null` for
 * non-Chat requests, empty route sets, or when at least one route accepts `presence`.
 */
export function incompatibleChatCapField(
  model: string,
  protocol: Protocol,
  routes: readonly Pick<RouteRecord, "chatCapField">[],
  presence: ChatCapPresence,
): ApiError | null {
  if (protocol !== "open_ai_chat" || routes.length === 0) return null;
  if (routes.some((r) => chatCapFieldMatches(r.chatCapField, presence))) return null;
  const fields = new Set<ChatCapField>();
  for (const r of routes) {
    if (r.chatCapField !== undefined) fields.add(r.chatCapField);
  }
  if (fields.size === 1 && fields.has("max_tokens")) {
    return new ApiError(400, "unsupported_parameter")
      .withMessage(
        `The provider for \`${model}\` takes \`max_tokens\`; send \`max_tokens\` instead of \`max_completion_tokens\`, or choose another model.`,
      )
      .withParam("max_completion_tokens")
      .withHelp("docs");
  }
  if (fields.size === 1 && fields.has("max_completion_tokens")) {
    if (presence.hasMaxTokens) {
      return new ApiError(400, "unsupported_parameter")
        .withMessage(
          `The provider for \`${model}\` takes \`max_completion_tokens\`; send \`max_completion_tokens\` instead of \`max_tokens\`, or choose another model.`,
        )
        .withParam("max_tokens")
        .withHelp("docs");
    }
    return new ApiError(400, "unsupported_parameter")
      .withMessage(
        `The provider for \`${model}\` requires \`max_completion_tokens\`; include \`max_completion_tokens\`, or choose another model.`,
      )
      .withParam("max_completion_tokens")
      .withHelp("docs");
  }
  return new ApiError(400, "unsupported_parameter")
    .withMessage(
      `No provider for \`${model}\` accepts both \`max_tokens\` and \`max_completion_tokens\` together; send only one of them, or choose another model.`,
    )
    .withParam("max_completion_tokens")
    .withHelp("docs");
}

const ANTHROPIC_VENDOR_PREFIX = "anthropic/";

/** What `resolveAnthropicBareModel` reads of a snapshot: serving routes, mapped pairs, and confidential-lane pairs. */
export interface AnthropicCatalogueSnapshot {
  readonly routes: readonly { readonly model: string; readonly trafficUntil?: number }[];
  readonly mapped?: readonly { readonly model: string }[];
  readonly laneServed?: Readonly<Record<string, number>>;
}

/**
 * Whether `model` exists in Gray's live/mapped catalogue (`unrouted`'s rule): at least one serving route (excluding
 * statically uncovered stack placeholders, `STACK_UNCOVERED_TRAFFIC_UNTIL_MS`), a mapped pair, or a confidential-lane
 * pair.
 */
function catalogueHasModel(snapshot: AnthropicCatalogueSnapshot, model: string): boolean {
  if (snapshot.routes.some((r) => r.model === model && !namesOnly(r))) return true;
  if (snapshot.mapped?.some((m) => m.model === model) === true) return true;
  const served = snapshot.laneServed;
  return served !== undefined && LANE_PROTOCOLS.some((p) => Object.hasOwn(served, laneServedKey(model, p)));
}

/**
 * Anthropic's own model ids write the version with hyphens and may end in a snapshot date
 * (`claude-<family>-<major>-<minor>[-YYYYMMDD]`, as in `claude-sonnet-4-5-20250929`), where Gray's catalogue writes
 * `anthropic/claude-<family>-<major>.<minor>`. Lower case only; a minor of at most two digits, so a date never reads as
 * one (`claude-sonnet-5-20260601` has no minor and does not match).
 */
const ANTHROPIC_HYPHENATED_ID = /^claude-([a-z]+)-(\d{1,2})-(\d{1,2})(?:-\d{8})?$/;

/** `anthropic/claude-<family>-<major>.<minor>` for an id of Anthropic's hyphenated form, else null. */
export function anthropicDottedId(model: string): string | null {
  const m = ANTHROPIC_HYPHENATED_ID.exec(model);
  return m === null ? null : `${ANTHROPIC_VENDOR_PREFIX}claude-${m[1]}-${m[2]}.${m[3]}`;
}

/**
 * Resolves a bare model id (no `/` vendor prefix) on the Anthropic Messages API (`POST /v1/messages` and
 * `POST /v1/messages/count_tokens`): to `anthropic/<id>` when that exact id exists in Gray's catalogue, else, for an
 * id in Anthropic's hyphenated form (`anthropicDottedId`: `claude-opus-5-5`, `claude-sonnet-5-5-20260901`), to
 * `anthropic/claude-<family>-<major>.<minor>` when that id exists in the catalogue. A dated id names the undated
 * catalogue model: Gray lists no snapshot dates.
 *
 * No case-folding, no trimming, no fuzzy matching. An id that already contains `/`, an id that already exists
 * verbatim in the catalogue, any other protocol, or any bare id for which neither target exists is returned
 * unchanged so unknown bare ids still receive `404 model_not_found`.
 */
export function resolveAnthropicBareModel(snapshot: AnthropicCatalogueSnapshot, protocol: Protocol, model: string): string {
  if (protocol !== "anthropic_messages" || model.length === 0 || model.includes("/")) return model;
  if (catalogueHasModel(snapshot, model)) return model;
  const prefixed = `${ANTHROPIC_VENDOR_PREFIX}${model}`;
  if (catalogueHasModel(snapshot, prefixed)) return prefixed;
  const dotted = anthropicDottedId(model);
  return dotted !== null && catalogueHasModel(snapshot, dotted) ? dotted : model;
}

/** What a 404 `model_not_found` draws its suggestions from: the models the key's listing names (`listedIn`). */
export interface SuggestionScope {
  /** The key's model scope; empty: every model. */
  readonly scope: readonly string[];
  readonly feeBps: number;
}

/**
 * 404 `model_not_found` with up to three of `known` most like `model` (model_resolution.rs `not_found`). `known` is
 * what the key's `GET /v1/models` lists, so no unlisted model is ever named.
 */
export function modelNotFound(model: string, known: Iterable<string>): ApiError {
  const suggestions = suggest(model, known);
  let message = `The model \`${model}\` does not exist on Gray.`;
  if (suggestions.length > 0) message += ` Did you mean ${orList(suggestions.map(quoted))}?`;
  return new ApiError(404, "model_not_found").withMessage(message).withMeta("suggestions", suggestions);
}

/** "a", "a or b", "a, b or c". */
function orList(items: readonly string[]): string {
  if (items.length <= 1) return items.join("");
  return `${items.slice(0, -1).join(", ")} or ${items.at(-1)}`;
}

/**
 * `policy`: the operator's translation policy; an API it lets reach a served one is named as a path
 * the model can be called through, as one that serves it natively is. `preference`: the request's layered preference,
 * which tells a model left without a route only because the request named no routing mode (`modeRequired`); without
 * it that model's answer is `no_available_provider`. `pausedServes`: whether an auto-paused route could serve this request
 * once it is back (its client policy, preference and region; `reached`: whether it is on the API called or on one the
 * rules translate to). A capability no live route proved, which such a route did, is answered as a pause
 * (`capabilityRecovering`); without the predicate paused routes are not considered.
 */
export function unrouted(
  snapshot: GatewaySnapshot,
  request: CanonicalRequest,
  protocol: Protocol,
  nowMs: number,
  mediaUnknown: boolean,
  policy?: TranslationRules,
  preference?: Preference,
  laneVideoV25Wire: GatewayConfig["laneVideoV25Wire"] = "off",
  suggestFrom?: SuggestionScope,
  laneChatCap?: ChatCapPresence,
  pausedServes?: (route: RouteRecord, reached: boolean) => boolean,
): ApiError {
  const model = request.model;
  // Whether Gray's confidential VM serves the model on this API there (`laneModel`): a pause here says so, and a model
  // this gateway does not know is served there. The lane's own snapshot carries no lane pairs, so in lane mode never.
  const atLane = laneModel(snapshot, model, protocol, true, nowMs);
  const routes = snapshot.routes.filter((r) => r.model === model);
  const unexpired = routes.filter((r) => routeServes(r.expiresAt, nowMs));
  // Stack routes published with `STACK_UNCOVERED_TRAFFIC_UNTIL_MS` (0) are names-only placeholders: excluded from
  // `serving` / `servingUnexpired` so statically uncovered models (also absent from `snapshot.mapped`) fall through to
  // 404 or 400 `wrong_api_for_model`, while temporarily unservable models (cooling accounts or decline-suppressed, kept
  // in `snapshot.mapped`) still hit the `mapped` check below and answer 503 with `Retry-After`.
  const serving = routes.filter((r) => !namesOnly(r));
  const servingUnexpired = serving.filter((r) => routeServes(r.expiresAt, nowMs));
  // Live: the routes that may get traffic (including the Video v2.5 wire-flag eligibility guard). One past its traffic
  // limit or blocked by `LANE_VIDEO_V25_WIRE=off` proves nothing and names no path: no request reaches it.
  const live = servingUnexpired.filter((r) => takesTraffic(r, nowMs) && isVideoOfferRoutable(r, { laneVideoV25Wire }));
  // The upstream protocols that could serve a request through `protocol`: itself, and the translation
  // targets the rules allow for the model (the operator's, or the confidential entry's own).
  const targets: Protocol[] = [protocol, ...(policy?.upstreams(model, protocol) ?? [])];
  // A lane relay's route serves its own API only, never a translation (translate.ts `entryRules`): on a target API it
  // proves nothing for this request. Only the confidential entry's snapshot has such routes.
  const reaches = (r: RouteRecord) => r.protocol === protocol || (targets.includes(r.protocol) && r.auth !== "lane_relay");
  const here = live.filter(reaches);
  if (here.length > 0) {
    // Where else the model takes images: an image edits route, or a generation route of another API that
    // proved image input (model_resolution.rs on main), each path once, in order.
    const elsewhere = [
      ...new Set(
        live
          .filter((r) => r.protocol !== protocol && (r.protocol === "open_ai_image_edits" || (isGeneration(r.protocol) && r.capabilities.vision)))
          .map((r) => `POST ${endpointPath(r.protocol, model, false)}`),
      ),
    ].sort(compareUtf8);
    const missing = missingCapability(model, protocol, here, request, mediaUnknown, elsewhere);
    if (missing !== null) {
      // A route its model check holds is not auto-paused: no recovery check of live traffic brings it back.
      const recovering =
        pausedServes !== undefined &&
        servingUnexpired.some(
          (r) =>
            r.availabilityDown === true &&
            r.modelCheckHeld !== true &&
            routeTakesTraffic(r.expiresAt, r.trafficUntil, nowMs) &&
            isVideoOfferRoutable(r, { laneVideoV25Wire }) &&
            capable(r, request, mediaUnknown) &&
            pausedServes(r, reaches(r)),
        );
      return recovering ? capabilityRecovering() : missing;
    }
    if (laneChatCap !== undefined) {
      const hasDownCompatible = servingUnexpired.some(
        (r) =>
          r.availabilityDown === true &&
          routeTakesTraffic(r.expiresAt, r.trafficUntil, nowMs) &&
          isVideoOfferRoutable(r, { laneVideoV25Wire }) &&
          reaches(r) &&
          chatCapFieldMatches(r.chatCapField, laneChatCap),
      );
      if (!hasDownCompatible) {
        const capError = incompatibleChatCapField(model, protocol, here, laneChatCap);
        if (capError !== null) return capError;
      }
    }
    // A mode would let a live route here serve, and no unexpired route here serves without one: a route the request may
    // use that is resting or out of traffic for now keeps the answer a pause.
    if (preference !== undefined && here.some((r) => awaitsMode(preference, r)) && !unexpired.some((r) => reaches(r) && isVideoOfferRoutable(r, { laneVideoV25Wire }) && tierAdmitted(preference, r))) return modeRequired(model, protocol, here);
    return noProvider(model, atLane);
  }
  // Its serving routes here have not expired, and every one is past its release traffic window or requires v2.5 wire
  // (not merely availability-down on an otherwise routable offer, which falls through to `noProvider` with Retry-After):
  // a pause with no time to name.
  if (
    servingUnexpired.some((r) => reaches(r) && r.availabilityDown !== true) &&
    !servingUnexpired.some((r) => reaches(r) && r.availabilityDown === true && isVideoOfferRoutable(r, { laneVideoV25Wire }))
  ) {
    return noProviderUndated(model, atLane);
  }
  // A provider maps the model on this API (or on a translation target), but its route is not verified
  // now: a pause, not a wrong API (`GatewaySnapshot.mapped`). A snapshot without the pairs says it by its serving routes.
  const mapped = snapshot.mapped;
  const mappedHere = mapped !== undefined ? mapped.some((m) => m.model === model && targets.includes(m.protocol)) : serving.some((r) => r.protocol === protocol);
  if (mappedHere) return noProvider(model, atLane);
  const served = new Set(live.map((r) => r.protocol));
  const paths: string[] = [];
  for (const client of [...GENERATION, ...[...served].filter((p) => !GENERATION.includes(p))]) {
    const reachable = served.has(client) || (GENERATION.includes(client) && (policy?.upstreams(model, client)?.some((u) => served.has(u)) ?? false));
    if (reachable && client !== protocol) paths.push(`POST ${endpointPath(client, model, false)}`);
  }
  if (paths.length > 0) {
    return new ApiError(400, "wrong_api_for_model")
      .withMessage(`The model \`${model}\` is not served through ${protocolTitle(protocol)}. Call it through: ${paths.join(", ")}.`)
      .withMeta("paths", paths)
      .withHelp(null);
  }
  if (serving.length > 0 || (mapped?.some((m) => m.model === model) ?? false)) return noProvider(model, atLane);
  // A model only Gray's confidential VM serves, on this API there: not one it serves only on another API, which it does
  // not translate.
  if (atLane) return new ApiError(404, "model_at_lane");
  // The suggestions come from what the key's own listing names (every API, no translation needed to list it).
  const known = suggestFrom === undefined ? [] : listedIn(snapshot, NO_TRANSLATION, suggestFrom.scope, null, nowMs, suggestFrom.feeBps).keys();
  return modelNotFound(model, known);
}
