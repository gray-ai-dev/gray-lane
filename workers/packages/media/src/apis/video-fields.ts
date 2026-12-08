/**
 * Pure functional-core validator for `POST /v1/videos` entry-mode fields (Video Protocol v2.5).
 *
 * One declarative family table (`VIDEO_FIELD_FAMILIES`), one key normalizer
 * (`normalizeVideoFieldKey`), one billing-alias/conflict checker, one pricing-modifier extractor,
 * and one external-URI isolator (`isForbiddenExternalUri` / `validateVideoFieldValue`) serve both
 * JSON and multipart form decoding identically.
 */
import { rustTrim } from "@gray/protocol";
import { type Json, type JsonObject, isObject, parseStrict } from "@gray/json";
import { invalid } from "./common.ts";
import { sniffSmuggledMedia } from "./media-duration.ts";

/** Max nesting depth scanned for external URIs in request metadata and extension fields. */
export const MAX_URL_SCAN_DEPTH = 64;
/** Max length of a `resolution` or `mode`/`quality`/`tier` selector token so combined `size:resolution:tier:audio` fits in 64 bytes. */
export const MAX_MODIFIER_TOKEN_LEN = 20;
const MODIFIER_TOKEN = /^[a-z0-9._-]+$/;

/** Base tier values that allow fallback to standard `size` / `*` when not explicitly priced. */
export const BASE_VIDEO_TIERS = new Set(["default", "auto", "standard", "std"]);

export type VideoFieldFamily =
  | "duration_alias"
  | "count_alias"
  | "billing_core"
  | "audio"
  | "tier"
  | "resolution";

/**
 * Single declarative source of truth for normalized video field families.
 * Every entry is normalized via `normalizeVideoFieldKey` (lowercase with `_` and `-` removed).
 */
export const VIDEO_FIELD_FAMILIES = {
  duration_alias: ["duration", "durationseconds", "videolength", "length", "numframes", "frames"],
  count_alias: ["n", "numoutputs", "numvideos", "numberofvideos", "samplecount", "samples", "count", "videocount", "batchsize"],
  billing_core: ["seconds", "size"],
  audio: ["generateaudio", "withaudio", "audio", "enableaudio"],
  tier: ["quality", "mode", "tier"],
  resolution: ["resolution"],
} as const satisfies Record<VideoFieldFamily, readonly string[]>;

const KEY_TO_FAMILY: ReadonlyMap<string, VideoFieldFamily> = (() => {
  const map = new Map<string, VideoFieldFamily>();
  for (const [family, keys] of Object.entries(VIDEO_FIELD_FAMILIES) as [VideoFieldFamily, readonly string[]][]) {
    for (const key of keys) map.set(key, family);
  }
  return map;
})();

/** Normalizes a top-level or `metadata` key before matching: lowercase with `_` and `-` removed. */
export function normalizeVideoFieldKey(key: string): string {
  return key.toLowerCase().replace(/[_-]/g, "");
}

/** Looks up the canonical family of a normalized key (stripping optional trailing `[]` for form keys). */
export function videoFieldFamilyOf(normalizedKey: string): { readonly family: VideoFieldFamily | undefined; readonly baseKey: string } {
  const baseKey = normalizedKey.endsWith("[]") ? normalizedKey.slice(0, -2) : normalizedKey;
  return { family: KEY_TO_FAMILY.get(baseKey), baseKey };
}

export interface NormalizedVideoField<V> {
  readonly rawKey: string;
  readonly normalizedKey: string;
  readonly value: V;
}

export type NormalizedVideoScope<V> = ReadonlyMap<string, NormalizedVideoField<V>>;

/** Price-bearing video modifiers extracted from top-level fields and `metadata`. */
export interface VideoPricingModifiers {
  readonly resolution: string | undefined;
  readonly tier: string | undefined;
  readonly tierField: string | undefined;
  readonly audio: boolean | undefined;
  readonly audioField: string | undefined;
}

export const EMPTY_VIDEO_PRICING: VideoPricingModifiers = {
  resolution: undefined,
  tier: undefined,
  tierField: undefined,
  audio: undefined,
  audioField: undefined,
};

/**
 * Indexes a JSON object (top-level request or `metadata`) by normalized key.
 * Throws `400 invalid_request_field` if any two distinct keys in the same object normalize to the same name.
 */
export function indexNormalizedJsonScope(obj: JsonObject, scopeName: string | undefined): NormalizedVideoScope<Json> {
  const scope = new Map<string, NormalizedVideoField<Json>>();
  for (const [rawKey, value] of Object.entries(obj)) {
    const normalizedKey = normalizeVideoFieldKey(rawKey);
    const existing = scope.get(normalizedKey);
    if (existing !== undefined) {
      throw normalizedKeyConflict(existing.rawKey, rawKey, scopeName);
    }
    scope.set(normalizedKey, { rawKey, normalizedKey, value });
  }
  return scope;
}

/**
 * Validates every multipart part name up front against `normalizeVideoFieldKey` so two distinct raw
 * names normalizing to the same key (for example `generate_audio` and `generateAudio`, or
 * `duration_seconds` and `durationSeconds`) always return a 400 conflict before any per-field check,
 * matching `indexNormalizedJsonScope`.
 */
export function normalizeFormFieldNames(parts: readonly { readonly name: string }[]): readonly string[] {
  const seenRawByNorm = new Map<string, string>();
  const normalized: string[] = [];
  for (const part of parts) {
    const normalizedKey = normalizeVideoFieldKey(part.name);
    const existing = seenRawByNorm.get(normalizedKey);
    if (existing !== undefined && existing !== part.name) {
      throw normalizedKeyConflict(existing, part.name, undefined);
    }
    seenRawByNorm.set(normalizedKey, part.name);
    normalized.push(normalizedKey);
  }
  return normalized;
}

function normalizedKeyConflict(firstRaw: string, secondRaw: string, scopeName: string | undefined) {
  const first = scopeName === undefined ? firstRaw : `${scopeName}.${firstRaw}`;
  const second = scopeName === undefined ? secondRaw : `${scopeName}.${secondRaw}`;
  return invalid("invalid_request_field")
    .withParam(second)
    .withMessage(`Conflicting keys \`${first}\` and \`${second}\` normalize to the same field.`);
}

/** Checks a single key against the declarative billing-alias families (`duration_alias`, `count_alias`, and `billing_core`). */
export function assertVideoKeyAllowed(rawKey: string, normalizedKey: string, nested: boolean): void {
  const { family, baseKey } = videoFieldFamilyOf(normalizedKey);
  if (family === "duration_alias" || family === "count_alias") {
    throw billingAliasRefusal(rawKey, family, baseKey, nested);
  }
  if (family === "billing_core" && (nested || rawKey !== baseKey)) {
    throw billingAliasRefusal(rawKey, family, baseKey, nested);
  }
}

/** Checks every entry in a normalized JSON scope against the billing-alias families. */
export function assertScopeBillingAliases(scope: NormalizedVideoScope<Json>, nested: boolean): void {
  for (const entry of scope.values()) {
    assertVideoKeyAllowed(entry.rawKey, entry.normalizedKey, nested);
  }
}

function billingAliasRefusal(rawName: string, family: "duration_alias" | "count_alias" | "billing_core", baseKey: string, nested: boolean) {
  const target = baseKey === "size" ? "top-level `size`" : "top-level `seconds`";
  const where = nested ? "inside `metadata`" : "at top level";
  const detail =
    family === "duration_alias" || family === "billing_core"
      ? `Set ${target} instead of \`${rawName}\` ${where}.`
      : `Gray creates one video per \`POST /v1/videos\` job and does not accept \`${rawName}\` ${where}.`;
  return invalid("unsupported_request_field").withParam(nested ? `metadata.${rawName}` : rawName).withMessage(detail);
}

/**
 * Matches external URIs (`GW-16`) after stripping leading C0 controls/whitespace, removing embedded
 * ASCII tabs/newlines (WHATWG URL normalization), and mapping `\` to `/`: blocks `//host`,
 * `\\host`, any `<scheme>://` URI, and scheme-without-`//` forms of fetchable/executable schemes
 * (`http:`, `https:`, `ftp:`, `ws:`, `wss:`, `file:`, `data:`, `javascript:`, `blob:`), while
 * allowing safe inline base64 data URIs for supported image, video, and audio reference types and
 * benign colon metadata such as `"env:prod"` or `"user:alice"`.
 */
const LEADING_CONTROLS_AND_WS = /^[\x00-\x20]+/;
const SAFE_INLINE_IMAGE_DATA_URI = /^data:image\/(?:png|jpeg|webp);base64,/i;
const SAFE_INLINE_VIDEO_DATA_URI = /^data:video\/(?:mp4|quicktime|webm);base64,/i;
const SAFE_INLINE_AUDIO_DATA_URI = /^data:audio\/(?:mpeg|mp3|wav|x-wav|wave|mp4|x-m4a|m4a|ogg|flac|x-flac);base64,/i;
const FORBIDDEN_EXTERNAL_URI = /^(?:\/\/|[a-zA-Z][a-zA-Z0-9+.-]*:\/\/|(?:https?|ftp|wss?|file|data|javascript|blob):[^\x00-\x20])/i;

export function isForbiddenExternalUri(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const normalized = value.replace(LEADING_CONTROLS_AND_WS, "").replace(/[\t\n\r]+/g, "").replace(/\\/g, "/");
  if (SAFE_INLINE_IMAGE_DATA_URI.test(normalized) || SAFE_INLINE_VIDEO_DATA_URI.test(normalized) || SAFE_INLINE_AUDIO_DATA_URI.test(normalized)) return false;
  return FORBIDDEN_EXTERNAL_URI.test(normalized);
}

/**
 * Returns true if a string in an unrecognized extension field or `metadata` carries inline media
 * (either a `data:image|video|audio/...;base64,...` URI or a bare base64 string whose decoded header
 * sniffs as image, video, or audio). Prevents callers from smuggling reference media outside the
 * canonical reference fields to bypass modality classification or composite input-media billing.
 */
export function isSmuggledInlineMedia(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const normalized = value.replace(LEADING_CONTROLS_AND_WS, "").replace(/[\t\n\r]+/g, "").replace(/\\/g, "/");
  if (SAFE_INLINE_IMAGE_DATA_URI.test(normalized) || SAFE_INLINE_VIDEO_DATA_URI.test(normalized) || SAFE_INLINE_AUDIO_DATA_URI.test(normalized)) {
    return true;
  }
  const trimmed = rustTrim(value);
  // Smallest supported sniffable media header is 3-12 bytes (16+ base64 chars); decode at most the first 64 chars (48 bytes) in O(1).
  if (trimmed.length < 16) return false;
  const body = trimmed.replace(/=+$/, "");
  const pad = trimmed.length - body.length;
  if (pad > 2 || (pad > 0 && trimmed.length % 4 !== 0) || body.length % 4 === 1) return false;
  if (!/^[A-Za-z0-9+/_-]+$/.test(body)) return false;
  const prefixLen = Math.min(body.length, 64) & ~3;
  if (prefixLen < 4) return false;
  try {
    const binary = atob(body.slice(0, prefixLen).replaceAll("-", "+").replaceAll("_", "/"));
    const head = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return sniffSmuggledMedia(head);
  } catch {
    return false;
  }
}

function externalUriRefusal(param: string) {
  return invalid("unsupported_input_reference")
    .withParam(param)
    .withMessage("Gray does not forward external URLs in video requests. Upload reference images, video, or audio inline with `multipart/form-data` instead.");
}

function smuggledMediaRefusal(param: string) {
  return invalid("unsupported_input_reference")
    .withParam(param)
    .withMessage(
      "Reference images, video, and audio must be sent in the standard reference media fields (`input_reference`, `first_frame`, `last_frame`, `reference_images`, `input_video`, `reference_videos`, `input_audio`, `reference_audio`), not in extension fields or `metadata`.",
    );
}

/** Recursively verifies that no string inside a JSON value is a forbidden external URI or smuggled inline media payload. */
export function assertNoForbiddenUris(value: Json | undefined, param: string, depth = 0): void {
  if (value === undefined || value === null) return;
  if (depth > MAX_URL_SCAN_DEPTH) throw invalid("invalid_request_field").withParam(param);
  if (typeof value === "string") {
    if (isForbiddenExternalUri(value)) throw externalUriRefusal(param);
    if (isSmuggledInlineMedia(value)) throw smuggledMediaRefusal(param);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) assertNoForbiddenUris(item, param, depth + 1);
    return;
  }
  if (isObject(value)) {
    for (const [k, v] of Object.entries(value)) assertNoForbiddenUris(v, `${param}.${k}`, depth + 1);
  }
}

/**
 * Validates one field value (JSON value or multipart text field) against external URI isolation and media smuggling.
 * In multipart mode, JSON-encoded object/array strings are also parsed and scanned recursively.
 */
export function validateVideoFieldValue(value: Json | string | undefined, param: string, fromForm: boolean): void {
  if (fromForm && typeof value === "string") {
    if (isForbiddenExternalUri(value)) throw externalUriRefusal(param);
    if (isSmuggledInlineMedia(value)) throw smuggledMediaRefusal(param);
    const trimmed = rustTrim(value);
    if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
      let parsed: Json;
      try {
        parsed = parseStrict(trimmed);
      } catch {
        return;
      }
      assertNoForbiddenUris(parsed, param);
    }
    return;
  }
  assertNoForbiddenUris(value, param);
}

function parseModifierToken(raw: Json | string | undefined, param: string): string | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw !== "string") throw invalid("invalid_request_field").withParam(param);
  const normalized = rustTrim(raw).toLowerCase();
  if (normalized.length === 0 || normalized.length > MAX_MODIFIER_TOKEN_LEN || !MODIFIER_TOKEN.test(normalized)) {
    throw invalid("invalid_request_field").withParam(param);
  }
  return normalized;
}

function parseBoolFlag(raw: Json | string | undefined, param: string, fromForm: boolean): boolean | undefined {
  if (raw === undefined || raw === null) return undefined;
  if (typeof raw === "boolean") return raw;
  if (fromForm && typeof raw === "string") {
    const lower = rustTrim(raw).toLowerCase();
    if (lower === "true") return true;
    if (lower === "false") return false;
  }
  throw invalid("invalid_request_field").withParam(param).withMessage(`\`${param}\` must be a boolean.`);
}

/**
 * Extracts price-bearing video modifiers (`resolution`, `tier`, `audio`) from normalized top-level
 * and optional `metadata` scopes, rejecting conflicting values across top-level vs `metadata` or
 * across aliases within the same modifier family.
 */
export function extractVideoPricingModifiers(
  top: NormalizedVideoScope<Json | string>,
  metadata: NormalizedVideoScope<Json> | undefined,
  topFromForm: boolean,
): VideoPricingModifiers {
  const resolveSingle = <T>(
    keys: readonly string[],
    parse: (raw: Json | string | undefined, param: string, fromForm: boolean) => T | undefined,
    crossAliasMessage: string,
  ): { readonly value: T | undefined; readonly field: string | undefined } => {
    let chosen: T | undefined;
    let chosenField: string | undefined;
    for (const norm of keys) {
      const topEntry = top.get(norm);
      const metaEntry = metadata?.get(norm);
      const topVal = topEntry === undefined ? undefined : parse(topEntry.value, topEntry.rawKey, topFromForm);
      const metaVal = metaEntry === undefined ? undefined : parse(metaEntry.value, `metadata.${metaEntry.rawKey}`, false);
      if (topVal !== undefined && metaVal !== undefined && topVal !== metaVal) {
        throw invalid("invalid_request_field")
          .withParam(topEntry!.rawKey)
          .withMessage(`Conflicting \`${topEntry!.rawKey}\` values between top level and \`metadata\`.`);
      }
      const next = topVal ?? metaVal;
      if (next !== undefined) {
        const fieldName = topVal !== undefined ? topEntry!.rawKey : metaEntry!.rawKey;
        if (chosen !== undefined && chosen !== next) {
          throw invalid("invalid_request_field").withParam(fieldName).withMessage(crossAliasMessage);
        }
        chosen = next;
        chosenField ??= fieldName;
      }
    }
    return { value: chosen, field: chosenField };
  };

  const res = resolveSingle(
    VIDEO_FIELD_FAMILIES.resolution,
    (raw, param) => parseModifierToken(raw, param),
    "Conflicting `resolution` values in video request.",
  );
  const tier = resolveSingle(
    VIDEO_FIELD_FAMILIES.tier,
    (raw, param) => parseModifierToken(raw, param),
    "Conflicting tier (`quality`/`mode`/`tier`) values in video request.",
  );
  const audio = resolveSingle(
    VIDEO_FIELD_FAMILIES.audio,
    parseBoolFlag,
    "Conflicting audio flags in video request.",
  );

  return {
    resolution: res.value,
    tier: tier.value,
    tierField: tier.field,
    audio: audio.value,
    audioField: audio.field,
  };
}
