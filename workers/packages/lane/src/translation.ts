/**
 * The confidential entry's translation of a request onto another text API, declared and replayable
 * (docs/design/lane-provider-routes.md section 10). The entry serves a model on an API it has no route of on that API
 * by translating the request onto an API on which the model has endpoint routes there, and its receipt names the
 * translation (`request.translated`). The bytes it forwards are
 *
 *     after( T( before(received) ) )
 *
 * - `before`: Gray's ops on the client's body, the `request.modified` events before `request.translated`
 *   (`gray-lane-rewrites-v1`, the client's API): the routing preference and the fallback models the gateway reads and
 *   takes out, which the translation would refuse as unknown fields. A Gemini client has none.
 * - `T`: the published translation the event names (`declared_in`). The body as serde_json reads it, translated from
 *   the event's `from` to its `to`, then, when the event names an `output_cap`, that cap written into it; written as
 *   serde_json writes it. `translationPolicyForRequest` selects the lowest translation that writes the request:
 *   `gray-lane-translation-v5` for requests only v5 translates (@gray/protocol `hasTranslationV5Features`: a Responses
 *   `web_search` that may search the web, a Messages `context_management`, a Gemini `functionResponse.parts`, or a
 *   tool result carrying images sent to a Chat or Gemini upstream), `gray-lane-translation-v4` for Gemini requests
 *   carrying `role: "model"` `functionResponse`-only turns or OpenAI Responses requests using v4 tool features
 *   (`namespace` tool groups, offline `web_search` with `external_web_access: false`, function `defer_loading`, or
 *   `namespace` on `tool_choice` / `input[].function_call`), `gray-lane-translation-v3` for OpenAI Responses requests
 *   carrying top-level `client_metadata` without v4 features, and `gray-lane-translation-v2` for every other
 *   translated request, so unchanged receipts stay byte-identical for `gray-lane-verify` 1.6.0–1.11.0.
 *   `gray-lane-translation-v5` is @gray/protocol `translateRequest` and `applyOutputCap` (the open-source code the
 *   gateway runs); `gray-lane-translation-v4` is frozen via `translateRequestV4` (refusing v5 additions);
 *   `gray-lane-translation-v3` is frozen via `translateRequestV3` (accepting Responses `client_metadata`, refusing v4
 *   and v5 additions); `gray-lane-translation-v2` is frozen via `translateRequestV2` (refusing v3, v4 and v5
 *   additions); `gray-lane-translation-v1` is the frozen copy @gray/protocol `translateRequestV1` and
 *   `applyOutputCapV1`, with v1's reading of a Gemini path.
 * - `after`: Gray's ops on the translated body, the `request.modified` events after `request.translated`, declared in
 *   the same policy (the upstream's API): the route's upstream model. A Gemini upstream names its model in the URL and
 *   has none.
 *
 * The translation is a function of the client's bytes and what the receipt carries, so a customer reproduces it
 * exactly: the stream mode is the client's own (its body's `stream`, a Gemini path's method), a Gemini client's model
 * is its path's, and the only ids a request translation makes up, those of a Gemini client's function calls, are
 * numbered by their position (`gm_<turn>_<n>`). Ids, timestamps and the rest of what a translation generates belong to
 * the answer, which the receipt names by the hash of the bytes the client got.
 *
 * A receipt replays only under the translation it names, never another. A change to what `translateRequest` or
 * `applyOutputCap` writes for some request is therefore a new translation: a new policy id (`gray-lane-translation-v6`,
 * in @gray/attest `TRANSLATION_POLICIES` and `TRANSLATIONS` below), the previous output frozen, and a verifier that
 * carries every id, since a receipt signed under the old code must still replay.
 * The translation vectors pin what each id writes: test/translation-vectors.test.ts in this package, over the corpus
 * and the bytes per id in test/fixtures/translation-vectors.json. A change to the live translation's output fails them
 * until it comes with a new id.
 */
import { get, isObject, readSerdeBytes, toJsonString, type Json, type JsonObject } from "@gray/json";
import {
  applyOutputCap,
  applyOutputCapV1,
  hasGeminiModelFunctionResponse,
  hasResponsesV4Features,
  hasTranslationV5Features,
  hasTranslationV6Features,
  hasTranslationV7Features,
  hasTranslationV8Features,
  hasTranslationV9Features,
  Refusal,
  translateRequest,
  translateRequestV1,
  translateRequestV2,
  translateRequestV3,
  translateRequestV4,
  translateRequestV5,
  translateRequestV6,
  translateRequestV7,
  translateRequestV8,
} from "@gray/protocol";
import {
  TRANSLATED_APIS,
  TRANSLATION_POLICIES,
  requestModifiedEvent,
  requestTranslatedEvent,
  type RequestModifiedEvent,
  type TranslatedApi,
  type TranslationPolicyId,
} from "@gray/attest";
import { applyDeclaredChanges, type GrayRewriteOp } from "./changes.ts";
import { CACHE_SALT_BYTES, GRAY_LANE_REWRITES_V1, validateRewritePolicy, type LaneRewritePolicy } from "./policy.ts";
import { isLaneProtocol } from "./protocol.ts";
import { encodeUtf8 } from "./utf8.ts";

const MODEL_STRING = { kind: "string", min_bytes: 1, max_bytes: 512, forbid_control: true } as const;

/** The ops Gray may declare on a translated body, per upstream API: the route's upstream model. */
const TRANSLATED_BODY_RULES = {
  anthropic_messages: [
    { op: "set_member", path: "/model", value: MODEL_STRING },
    { op: "insert_member", path: "/model", value: MODEL_STRING },
  ],
  open_ai_chat: [
    { op: "set_member", path: "/model", value: MODEL_STRING },
    { op: "insert_member", path: "/model", value: MODEL_STRING },
  ],
  open_ai_responses: [
    { op: "set_member", path: "/model", value: MODEL_STRING },
    { op: "insert_member", path: "/model", value: MODEL_STRING },
  ],
};

/**
 * `gray-lane-translation-v1`: the ops Gray may declare on a translated body, per upstream API: the route's upstream
 * model (`set_member /model`, or `insert_member` for a body without one). The policy id is also what a
 * `request.translated` names as its translation (`declared_in`).
 */
export const GRAY_LANE_TRANSLATION_V1: LaneRewritePolicy = validateRewritePolicy({ id: "gray-lane-translation-v1", version: 1, protocols: TRANSLATED_BODY_RULES });
export const GRAY_LANE_TRANSLATION_V1_ID = "gray-lane-translation-v1" as const;
if (GRAY_LANE_TRANSLATION_V1.id !== GRAY_LANE_TRANSLATION_V1_ID) throw new Error("gray-lane-translation-v1's id");

/** `gray-lane-translation-v2`: v1's ops on the translated body, signed by default for requests without Responses `client_metadata`. */
export const GRAY_LANE_TRANSLATION_V2: LaneRewritePolicy = validateRewritePolicy({ id: "gray-lane-translation-v2", version: 2, protocols: TRANSLATED_BODY_RULES });
export const GRAY_LANE_TRANSLATION_V2_ID = "gray-lane-translation-v2" as const;
if (GRAY_LANE_TRANSLATION_V2.id !== GRAY_LANE_TRANSLATION_V2_ID) throw new Error("gray-lane-translation-v2's id");

/** `gray-lane-translation-v3`: v1's ops on the translated body, signed only for Responses requests carrying top-level `client_metadata`. */
export const GRAY_LANE_TRANSLATION_V3: LaneRewritePolicy = validateRewritePolicy({ id: "gray-lane-translation-v3", version: 3, protocols: TRANSLATED_BODY_RULES });
export const GRAY_LANE_TRANSLATION_V3_ID = "gray-lane-translation-v3" as const;
if (GRAY_LANE_TRANSLATION_V3.id !== GRAY_LANE_TRANSLATION_V3_ID) throw new Error("gray-lane-translation-v3's id");

/**
 * `gray-lane-translation-v4`: v1's ops on the translated body, signed for Gemini requests carrying `role: "model"`
 * `functionResponse`-only turns and OpenAI Responses requests using v4 tool features (`namespace`, offline
 * `web_search` with `external_web_access: false`, function `defer_loading: false`).
 */
export const GRAY_LANE_TRANSLATION_V4: LaneRewritePolicy = validateRewritePolicy({ id: "gray-lane-translation-v4", version: 4, protocols: TRANSLATED_BODY_RULES });
export const GRAY_LANE_TRANSLATION_V4_ID = "gray-lane-translation-v4" as const;
if (GRAY_LANE_TRANSLATION_V4.id !== GRAY_LANE_TRANSLATION_V4_ID) throw new Error("gray-lane-translation-v4's id");

/**
 * `gray-lane-translation-v5`: v1's ops on the translated body, signed for requests only v5 translates: a Responses
 * `web_search` that may search the web and a Messages `context_management` (each dropped and named), a Gemini
 * `functionResponse.parts` (its images kept), and a tool result carrying images sent to Chat (the images follow the
 * `tool` messages in a `user` message) or Gemini (`functionResponse.parts`).
 */
export const GRAY_LANE_TRANSLATION_V5: LaneRewritePolicy = validateRewritePolicy({ id: "gray-lane-translation-v5", version: 5, protocols: TRANSLATED_BODY_RULES });
export const GRAY_LANE_TRANSLATION_V5_ID = "gray-lane-translation-v5" as const;
if (GRAY_LANE_TRANSLATION_V5.id !== GRAY_LANE_TRANSLATION_V5_ID) throw new Error("gray-lane-translation-v5's id");

/**
 * `gray-lane-translation-v6`: v1's ops on the translated body, signed for requests only v6 translates: standalone
 * Anthropic `output_config.effort` without `thinking`, and disabled reasoning (`effort: "none"`) on verified
 * non-mandatory GPT-5.4+/5.5/5.6/6.x models.
 */
export const GRAY_LANE_TRANSLATION_V6: LaneRewritePolicy = validateRewritePolicy({ id: "gray-lane-translation-v6", version: 6, protocols: TRANSLATED_BODY_RULES });
export const GRAY_LANE_TRANSLATION_V6_ID = "gray-lane-translation-v6" as const;
if (GRAY_LANE_TRANSLATION_V6.id !== GRAY_LANE_TRANSLATION_V6_ID) throw new Error("gray-lane-translation-v6's id");

/**
 * `gray-lane-translation-v7`: v1's ops on the translated body, signed for requests only v7 translates: Responses
 * freeform `custom` tools (`tools[].type === "custom"`, `tool_choice`, `custom_tool_call` / `custom_tool_call_output`),
 * Anthropic adaptive thinking on Claude 4.7+/5.x/Fable/Mythos models, legacy Anthropic placeholder `max_tokens`
 * preservation when reasoning budget >= 4096 and cap is omitted, Chat leading-system / consecutive-user merging, and
 * folding mid-turn system/developer messages into user turns.
 */
export const GRAY_LANE_TRANSLATION_V7: LaneRewritePolicy = validateRewritePolicy({ id: "gray-lane-translation-v7", version: 7, protocols: TRANSLATED_BODY_RULES });
export const GRAY_LANE_TRANSLATION_V7_ID = "gray-lane-translation-v7" as const;
if (GRAY_LANE_TRANSLATION_V7.id !== GRAY_LANE_TRANSLATION_V7_ID) throw new Error("gray-lane-translation-v7's id");

/**
 * `gray-lane-translation-v8`: v1's ops on the translated body, signed for requests only v8 translates: Anthropic
 * Messages `thinking.display`, tool `defer_loading` / `eager_input_streaming`, `messages[].role === "system"`,
 * `tool_use.caller`, and `tool_result` `tool_reference` blocks. For those requests it also withholds each
 * `defer_loading: true` tool no turn loaded (named by a `tool_reference`, called by a `tool_use`, or named by
 * `tool_choice`), declared as `defer_loading`; declares `system_folded` when a mid-conversation system message reaches
 * the model inside a user turn; and refuses a body that leaves no user turn (`translation_invalid_request`).
 */
export const GRAY_LANE_TRANSLATION_V8: LaneRewritePolicy = validateRewritePolicy({ id: "gray-lane-translation-v8", version: 8, protocols: TRANSLATED_BODY_RULES });
export const GRAY_LANE_TRANSLATION_V8_ID = "gray-lane-translation-v8" as const;
if (GRAY_LANE_TRANSLATION_V8.id !== GRAY_LANE_TRANSLATION_V8_ID) throw new Error("gray-lane-translation-v8's id");

/**
 * `gray-lane-translation-v9`: v1's ops on the translated body, signed for requests only v9 translates: Anthropic
 * Messages `thinking.display: "updates"` (interactive Claude Code 2.1.x), dropped and declared as `thinking_display`, and
 * top-level `safeguards` of type `dangerous_tool_use` (Claude Code's auto mode), dropped whole and declared as `safeguards`.
 */
export const GRAY_LANE_TRANSLATION_V9: LaneRewritePolicy = validateRewritePolicy({ id: "gray-lane-translation-v9", version: 9, protocols: TRANSLATED_BODY_RULES });
export const GRAY_LANE_TRANSLATION_V9_ID = "gray-lane-translation-v9" as const;
if (GRAY_LANE_TRANSLATION_V9.id !== GRAY_LANE_TRANSLATION_V9_ID) throw new Error("gray-lane-translation-v9's id");

/** The path of the cache scope v10 writes on a translated Chat body (@gray/gateway `FIDES_CACHE_SALT_PATH`). */
export const TRANSLATED_CACHE_SALT_PATH = "/cache_salt";

/** v1's ops on a translated body, and on Chat one `insert_member /cache_salt` of exactly 22 bytes. */
const TRANSLATED_BODY_RULES_V10 = {
  ...TRANSLATED_BODY_RULES,
  open_ai_chat: [
    ...TRANSLATED_BODY_RULES.open_ai_chat,
    { op: "insert_member", path: TRANSLATED_CACHE_SALT_PATH, value: { kind: "string", min_bytes: CACHE_SALT_BYTES, max_bytes: CACHE_SALT_BYTES, forbid_control: true } },
  ],
};

/**
 * `gray-lane-translation-v10`: v9's translation (the same code, `translateRequest` and `applyOutputCap`), and after it,
 * on a Chat body, one `insert_member /cache_salt` of exactly 22 bytes: the workspace's cache scope for an attested
 * `fides-cvm/v1` upstream, which keeps one prompt cache per `cache_salt` (as gray-lane-rewrites-v5 does for a native
 * Chat request). The translation rebuilds the body from its own model, so a client's `cache_salt` never reaches the
 * translated body and the op is always an insert. The entry signs v10 only on a route to an attested upstream, always,
 * whatever the body holds; {@link translationPolicyForRequest} never picks it. A verifier accepts v10 only with every
 * attempt verified on such an upstream and exactly one salt op; requests to a provider's own API keep v2 to v9.
 */
export const GRAY_LANE_TRANSLATION_V10: LaneRewritePolicy = validateRewritePolicy({ id: "gray-lane-translation-v10", version: 10, protocols: TRANSLATED_BODY_RULES_V10 });
export const GRAY_LANE_TRANSLATION_V10_ID = "gray-lane-translation-v10" as const;
if (GRAY_LANE_TRANSLATION_V10.id !== GRAY_LANE_TRANSLATION_V10_ID) throw new Error("gray-lane-translation-v10's id");

/**
 * Default translation policy the entry signs for requests using none of the v3, v4 or v5 additions
 * (keeping v2 receipts byte-identical for `gray-lane-verify` 1.6.0–1.11.0). Use {@link translationPolicyForRequest}
 * when signing a request so v3/v4/v5 shapes select their respective policies.
 */
export const GRAY_LANE_TRANSLATION_ID: TranslationPolicyId = GRAY_LANE_TRANSLATION_V2_ID;
export const GRAY_LANE_TRANSLATION: LaneRewritePolicy = GRAY_LANE_TRANSLATION_V2;

/**
 * Selects the translation policy id and rewrite policy the entry signs for one translated request from `from` to
 * `to`, the lowest one that writes it (v5 writes what v4 writes for every request v4 translates, and so on down):
 * `gray-lane-translation-v5` when @gray/protocol `hasTranslationV5Features(from, to, clientBody)`: a Responses
 * `web_search` that may search the web, a Messages `context_management` that is not null, a Gemini
 * `functionResponse.parts`, or, only when `to` is Chat or Gemini, a tool result carrying images (to Messages and
 * Responses such a result keeps its v2 to v4 id, as before);
 * `gray-lane-translation-v4` when `from === "gemini"` and `clientBody` carries a `role: "model"`
 * `functionResponse`-only turn, or when `from === "open_ai_responses"` and `clientBody` uses v4
 * Responses tool features (`namespace` tool groups, offline `web_search` with
 * `external_web_access: false`, function `defer_loading`, or `namespace` on `tool_choice` /
 * `input[].function_call`); `gray-lane-translation-v3` when `from === "open_ai_responses"` and
 * `clientBody` is a JSON object carrying a top-level `client_metadata` member without v4 features;
 * `gray-lane-translation-v2` for every other translated request.
 */
export function translationPolicyForRequest(
  from: TranslatedApi,
  to: TranslatedApi,
  clientBody: Json,
  pathModel?: string,
  outputCap?: bigint,
): {
  readonly id: TranslationPolicyId;
  readonly policy: LaneRewritePolicy;
} {
  if (hasTranslationV9Features(from, clientBody)) {
    return { id: GRAY_LANE_TRANSLATION_V9_ID, policy: GRAY_LANE_TRANSLATION_V9 };
  }
  if (hasTranslationV8Features(from, clientBody)) {
    return { id: GRAY_LANE_TRANSLATION_V8_ID, policy: GRAY_LANE_TRANSLATION_V8 };
  }
  if (hasTranslationV7Features(from, to, clientBody, pathModel, outputCap)) {
    return { id: GRAY_LANE_TRANSLATION_V7_ID, policy: GRAY_LANE_TRANSLATION_V7 };
  }
  if (hasTranslationV6Features(from, to, clientBody, pathModel)) {
    return { id: GRAY_LANE_TRANSLATION_V6_ID, policy: GRAY_LANE_TRANSLATION_V6 };
  }
  if (hasTranslationV5Features(from, to, clientBody)) {
    return { id: GRAY_LANE_TRANSLATION_V5_ID, policy: GRAY_LANE_TRANSLATION_V5 };
  }
  if (
    (from === "gemini" && hasGeminiModelFunctionResponse(clientBody)) ||
    (from === "open_ai_responses" && hasResponsesV4Features(clientBody))
  ) {
    return { id: GRAY_LANE_TRANSLATION_V4_ID, policy: GRAY_LANE_TRANSLATION_V4 };
  }
  if (from === "open_ai_responses" && isObject(clientBody) && Object.hasOwn(clientBody, "client_metadata")) {
    return { id: GRAY_LANE_TRANSLATION_V3_ID, policy: GRAY_LANE_TRANSLATION_V3 };
  }
  return { id: GRAY_LANE_TRANSLATION_V2_ID, policy: GRAY_LANE_TRANSLATION_V2 };
}

/**
 * The names a translated request lists as dropped that no replay of the body gives: the client headers it does not
 * forward (@gray/translation `Translation.noteClientHeaders`: an Anthropic client's `anthropic-beta`). The receipt does
 * not carry headers, so a verifier accepts these beside the ones its replay finds.
 */
export const HEADER_DROPPED: readonly string[] = Object.freeze(["anthropic_beta"]);

/** Whether `api` is one of the four text APIs a translation names. */
export function isTranslatedApi(api: unknown): api is TranslatedApi {
  return typeof api === "string" && (TRANSLATED_APIS as readonly string[]).includes(api);
}

const GEMINI_GENERATION_PATH = /\/v1beta\/(?:models\/([^:]+)|([^:/]+\/[^:]+)):(generateContent|streamGenerateContent)$/;

/**
 * A Gemini generation path as the gateway serves it: `/v1beta/models/<model>` or `/v1beta/<org>/<model>`, then
 * `:generateContent` or `:streamGenerateContent` (@gray/lane-verify `protocolForEndpoint`). The model, percent-decoded,
 * and whether the method streams, or null for another path.
 */
export function geminiPathOf(endpoint: string): { readonly model: string; readonly stream: boolean } | null {
  const path = endpoint.split(/[?#]/, 1)[0] ?? "";
  const match = GEMINI_GENERATION_PATH.exec(path);
  if (match === null) return null;
  let model: string;
  try {
    model = decodeURIComponent(match[1] ?? match[2]!);
  } catch {
    return null;
  }
  if (model.length === 0) return null;
  return { model, stream: match[3] === "streamGenerateContent" };
}

/** gray-lane-translation-v1's reading of a Gemini path: the model as the path spells it. */
function geminiPathOfV1(endpoint: string): { readonly model: string; readonly stream: boolean } | null {
  const path = endpoint.split(/[?#]/, 1)[0] ?? "";
  const match = GEMINI_GENERATION_PATH.exec(path);
  if (match === null) return null;
  return { model: match[1] ?? match[2]!, stream: match[3] === "streamGenerateContent" };
}

/** One published translation: the ops it allows after it, how it reads a Gemini path, the request translation and the cap. */
interface Translation {
  readonly policy: LaneRewritePolicy;
  readonly geminiPath: (endpoint: string) => { readonly model: string; readonly stream: boolean } | null;
  readonly translate: (from: TranslatedApi, to: TranslatedApi, body: Json, pathModel: string | undefined, stream: boolean) => { readonly body: JsonObject; readonly dropped: readonly string[] };
  readonly applyOutputCap: (to: TranslatedApi, body: Json, cap: number) => readonly string[];
}

/** Every translation a receipt may name, by its id. Never change an entry's output; add an id. */
const TRANSLATIONS: Readonly<Record<TranslationPolicyId, Translation>> = {
  "gray-lane-translation-v1": { policy: GRAY_LANE_TRANSLATION_V1, geminiPath: geminiPathOfV1, translate: translateRequestV1, applyOutputCap: applyOutputCapV1 },
  "gray-lane-translation-v2": { policy: GRAY_LANE_TRANSLATION_V2, geminiPath: geminiPathOf, translate: translateRequestV2, applyOutputCap },
  "gray-lane-translation-v3": { policy: GRAY_LANE_TRANSLATION_V3, geminiPath: geminiPathOf, translate: translateRequestV3, applyOutputCap },
  "gray-lane-translation-v4": { policy: GRAY_LANE_TRANSLATION_V4, geminiPath: geminiPathOf, translate: translateRequestV4, applyOutputCap },
  "gray-lane-translation-v5": { policy: GRAY_LANE_TRANSLATION_V5, geminiPath: geminiPathOf, translate: translateRequestV5, applyOutputCap },
  "gray-lane-translation-v6": { policy: GRAY_LANE_TRANSLATION_V6, geminiPath: geminiPathOf, translate: translateRequestV6, applyOutputCap },
  "gray-lane-translation-v7": { policy: GRAY_LANE_TRANSLATION_V7, geminiPath: geminiPathOf, translate: translateRequestV7, applyOutputCap },
  "gray-lane-translation-v8": { policy: GRAY_LANE_TRANSLATION_V8, geminiPath: geminiPathOf, translate: translateRequestV8, applyOutputCap },
  "gray-lane-translation-v9": { policy: GRAY_LANE_TRANSLATION_V9, geminiPath: geminiPathOf, translate: translateRequest, applyOutputCap },
  "gray-lane-translation-v10": { policy: GRAY_LANE_TRANSLATION_V10, geminiPath: geminiPathOf, translate: translateRequest, applyOutputCap },
};
for (const id of TRANSLATION_POLICIES) if (TRANSLATIONS[id]?.policy.id !== id) throw new Error(`${id} has no translation`);

/** The translation `id` names, or null for an id this code does not carry. */
function translationOf(id: unknown): Translation | null {
  return typeof id === "string" && Object.hasOwn(TRANSLATIONS, id) ? TRANSLATIONS[id as TranslationPolicyId] : null;
}

/** The post-translation rewrite policy for `declaredIn`, or null when `declaredIn` is not a known translation policy. */
export function translationPolicyById(id: unknown): LaneRewritePolicy | null {
  return translationOf(id)?.policy ?? null;
}

/** What the replay needs besides the received bytes: the receipt's endpoint and its translation. */
export interface TranslationSpec {
  /** The receipt's `endpoint`: the path the client called. */
  readonly endpoint: string;
  readonly from: TranslatedApi;
  readonly to: TranslatedApi;
  /** The translation, by the id the receipt names (`request.translated.declared_in`); the entry chooses via `translationPolicyForRequest`. */
  readonly declaredIn: TranslationPolicyId;
  /** The cap Gray wrote into the translated body, when it wrote one (`request.translated.output_cap`). */
  readonly outputCap?: bigint;
}

export type TranslationReplay =
  | {
      readonly ok: true;
      /** The bytes forwarded: `after(T(before(received)))`. */
      readonly forwarded: Uint8Array;
      /** The translation's own bytes, before the ops `after` declares. */
      readonly translated: Uint8Array;
      /** The client fields the translated body does not carry, sorted and each once. */
      readonly dropped: readonly string[];
    }
  | { readonly ok: false; readonly reason: string };

function fail(reason: string): TranslationReplay {
  return { ok: false, reason };
}

/**
 * `after(T(before(received)))` for ops given as Gray applies them. A refusal is a value, never a throw: an op outside
 * its policy, a body the translation refuses, a cap outside u32.
 */
export function translateDeclared(received: Uint8Array, spec: TranslationSpec, before: readonly GrayRewriteOp[], after: readonly GrayRewriteOp[]): TranslationReplay {
  const { from, to } = spec;
  const translation = translationOf(spec.declaredIn);
  if (translation === null) return fail(`${String(spec.declaredIn)} is not a translation this code carries`);
  if (!isTranslatedApi(from) || !isTranslatedApi(to) || from === to) return fail("a translation names two different text APIs");
  let client = received;
  if (before.length > 0) {
    if (!isLaneProtocol(from)) return fail(`Gray declares no op on a ${from} body`);
    const applied = applyDeclaredChanges(received, from, { grayOps: before, appends: [], policy: GRAY_LANE_REWRITES_V1 });
    if (!applied.ok) return fail(`the ops on the client's body do not apply (${applied.code})`);
    client = applied.forwarded;
  }
  let body: Json;
  try {
    body = readSerdeBytes(client).value;
  } catch {
    return fail("the client's body is not JSON");
  }
  let pathModel: string | undefined;
  let stream: boolean;
  if (from === "gemini") {
    const path = translation.geminiPath(spec.endpoint);
    if (path === null) return fail(`${spec.endpoint} is not a Gemini generation path`);
    pathModel = path.model;
    stream = path.stream;
  } else {
    stream = isObject(body) && get(body, "stream") === true;
  }
  let encoded: JsonObject;
  const dropped = new Set<string>();
  try {
    const translated = translation.translate(from, to, body, pathModel, stream);
    encoded = translated.body;
    for (const name of translated.dropped) dropped.add(name);
    if (spec.outputCap !== undefined) {
      if (spec.outputCap < 1n || spec.outputCap > 4_294_967_295n) return fail("the output cap is not 1 to 4294967295");
      for (const name of translation.applyOutputCap(to, encoded, Number(spec.outputCap))) dropped.add(name);
    }
  } catch (error) {
    if (error instanceof Refusal) return fail(`the translation refuses the client's body (${error.code} ${error.param})`);
    throw error;
  }
  const written = encodeUtf8(toJsonString(encoded));
  if (!written.ok) return fail("the translated body is not well-formed text");
  let forwarded = written.bytes;
  if (after.length > 0) {
    if (!isLaneProtocol(to)) return fail(`Gray declares no op on a ${to} body`);
    const applied = applyDeclaredChanges(written.bytes, to, { grayOps: after, appends: [], policy: translation.policy });
    if (!applied.ok) return fail(`the ops on the translated body do not apply (${applied.code})`);
    forwarded = applied.forwarded;
  }
  return { ok: true, forwarded, translated: written.bytes, dropped: [...dropped].sort() };
}

/** A receipt's `request.modified` events as ops, or null when one is not an op of `policy` with a value it carries. */
function opsOf(events: readonly RequestModifiedEvent[], policy: LaneRewritePolicy): GrayRewriteOp[] | null {
  const ops: GrayRewriteOp[] = [];
  for (const event of events) {
    if (typeof event !== "object" || event === null || event.type !== "request.modified" || event.declared_in !== policy.id) return null;
    if (event.op === "remove_member") {
      if (event.value !== undefined || event.value_sha256 !== undefined) return null;
      ops.push({ op: "remove_member", path: event.path });
    } else if (event.op === "set_member" || event.op === "insert_member") {
      // A value the event carries only as a digest cannot be replayed (`replayForwarded`).
      if (event.value === undefined || event.value_sha256 !== undefined) return null;
      ops.push({ op: event.op, path: event.path, value: event.value });
    } else {
      return null;
    }
  }
  return ops;
}

/**
 * The replay a verifier runs (docs/design/lane-provider-routes.md section 10): the receipt's ops before and after its
 * `request.translated`, each under its own policy, and the translation it names (`spec.declaredIn`, the event's
 * `declared_in`) and no other, over the client's `received` bytes. The answer's `forwarded` is what the receipt's
 * `request.forwarded` must hash to. Never throws.
 */
export function replayTranslated(received: Uint8Array, spec: TranslationSpec, before: readonly RequestModifiedEvent[], after: readonly RequestModifiedEvent[]): TranslationReplay {
  const translation = translationOf(spec.declaredIn);
  if (translation === null) return fail(`${String(spec.declaredIn)} is not a translation this code carries`);
  const pre = opsOf(before, GRAY_LANE_REWRITES_V1);
  if (pre === null) return fail("an op before the translation is not one gray-lane-rewrites-v1 declares with its value");
  const post = opsOf(after, translation.policy);
  if (post === null) return fail(`an op after the translation is not one ${translation.policy.id} declares with its value`);
  try {
    return translateDeclared(received, spec, pre, post);
  } catch {
    // The replay is a total function of an untrusted receipt: an internal invariant answers a refusal, never a throw.
    return fail("the translation could not be replayed");
  }
}

/** What the gateway signs for a translated attempt: the ops before, the `request.translated`, the ops after. */
export interface TranslationEvents {
  readonly before: readonly JsonObject[];
  readonly translated: JsonObject;
  readonly after: readonly JsonObject[];
}

/**
 * The gateway's half (lane mode, an endpoint route): the forwarded bytes of a translated attempt and the events that
 * declare them, from the same function a verifier replays. `dropped` is what the gateway's translation names (its
 * `x-gray-translation-dropped`), which may add HEADER_DROPPED to the replay's own.
 */
export function translatedForwarded(
  received: Uint8Array,
  spec: TranslationSpec,
  before: readonly GrayRewriteOp[],
  after: readonly GrayRewriteOp[],
  dropped: readonly string[],
): { readonly ok: true; readonly forwarded: Uint8Array; readonly translated: Uint8Array; readonly events: TranslationEvents } | { readonly ok: false; readonly reason: string } {
  const replay = translateDeclared(received, spec, before, after);
  if (!replay.ok) return replay;
  const translationPolicy = TRANSLATIONS[spec.declaredIn].policy;
  const events = (ops: readonly GrayRewriteOp[], policy: LaneRewritePolicy): JsonObject[] =>
    ops.map((op) => requestModifiedEvent({ op: op.op, path: op.path, ...(op.op === "remove_member" || op.op === "wrap_input_text" ? {} : { value: op.value }), declaredIn: policy.id }));
  return {
    ok: true,
    forwarded: replay.forwarded,
    translated: replay.translated,
    events: {
      before: events(before, GRAY_LANE_REWRITES_V1),
      translated: requestTranslatedEvent({
        from: spec.from,
        to: spec.to,
        dropped: [...new Set([...replay.dropped, ...dropped])],
        ...(spec.outputCap === undefined ? {} : { outputCap: spec.outputCap }),
        declaredIn: spec.declaredIn,
      }),
      after: events(after, translationPolicy),
    },
  };
}
