/**
 * Video generation in OpenAI's video API shape: `POST /v1/videos` starts a job (this module),
 * `GET /v1/videos/{id}` reads it, `GET /v1/videos/{id}/content` downloads the result, and
 * `GET /v1/videos` / `DELETE /v1/videos/{id}` list and hide jobs (crates/gray-gateway/src/apis/video.rs;
 * its module docs give the billing design). A route serves the job from the provider's own videos
 * API. Customers only ever see Gray's job id.
 *
 * Billing: per output second at the serving offer's unit price for the request's selectors
 * (size, resolution, mode/quality/tier, and audio; docs/design/video-protocol-v2.4.md).
 * Standard requests fall back to `*`; requests with explicit elevated modifiers (`resolution`,
 * non-base `mode`/`quality`/`tier`, or `generate_audio`/`with_audio`/`audio`/`enable_audio: true`,
 * matched after normalizing keys to lowercase without `_` or `-`) require an exact
 * selector match so unpriced offers never underbill, matching text models' `service_tiers` routing.
 * The request reserves its `seconds` (8 when absent). Once the provider accepts the job, the hold
 * belongs to the job, which settles it once from its terminal state.
 */
import { type Protocol, rustTrim } from "@gray/protocol";
import { type Json, type JsonObject, get, isObject, parseStrict } from "@gray/json";
import { formText, invalid, jsonModel } from "./common.ts";
import { base64Encode } from "./egress.ts";
import { validSelector } from "./images.ts";
import { type ApiRequest, type FormPart, type MediaRoute, type Received, isDeferred, partBase64, partSize, partText } from "./types.ts";
import {
  BASE_VIDEO_TIERS,
  EMPTY_VIDEO_PRICING,
  VIDEO_FIELD_FAMILIES,
  assertScopeBillingAliases,
  assertVideoKeyAllowed,
  extractVideoPricingModifiers,
  indexNormalizedJsonScope,
  isForbiddenExternalUri,
  normalizeFormFieldNames,
  normalizeVideoFieldKey,
  validateVideoFieldValue,
  videoFieldFamilyOf,
  type NormalizedVideoField,
  type NormalizedVideoScope,
  type VideoPricingModifiers,
} from "./video-fields.ts";

export { VIDEO_FIELD_FAMILIES, isForbiddenExternalUri, normalizeVideoFieldKey, type VideoPricingModifiers };

/** Seconds reserved when the request names none: the longest default length among the video models Gray has served. */
export const DEFAULT_RESERVED_SECONDS = 8n;
/** Largest reference image, decoded (10 MiB). */
export const MAX_REFERENCE_BYTES = 10 * 1024 * 1024;
/** Most reference images one video create request may carry across all image fields. */
export const MAX_VIDEO_INPUT_IMAGES = 8;
/** Longest prompt a create may carry, in characters (Unicode scalar values). */
export const MAX_PROMPT_CHARS = 32_000;
/** Largest answer read to a video create; the video check reads its probe's create under the same bound (crates/gray-protocol/src/video_limits.rs). */
export const VIDEO_CREATE_RESPONSE_BYTES = 1024 * 1024;
/** Largest answer read to one video poll or delete (video_limits.rs). */
export const VIDEO_POLL_RESPONSE_BYTES = 4 * 1024 * 1024;
/** Bound on one video poll or delete exchange, connecting and reading the whole answer (video_limits.rs, 15 s). */
export const VIDEO_POLL_TIMEOUT_MS = 15_000;

/** Legacy closed field list for non-entry (`entry = false`) decoding kept for Rust conformance fixtures. */
const LEGACY_FIELDS = ["model", "prompt", "seconds", "size", "input_reference", "user"];

/** Normalized multipart form fields that carry binary or text reference images. */
const FORM_SINGULAR_IMAGE_KEYS = new Set(["inputreference", "lastframe", "endreference"]);
const FORM_ARRAY_IMAGE_KEYS = new Set(["inputreference[]", "referenceimages", "referenceimages[]"]);
/** Normalized JSON fields that carry inline reference images (`data:` URIs or bare base64). */
const JSON_IMAGE_KEYS = new Set(["inputreference", "lastframe", "endreference", "inputreferences", "referenceimages"]);
/** Normalized singular multipart text fields that may appear at most once (derived from `VIDEO_FIELD_FAMILIES`). */
const FORM_SINGULAR_TEXT_KEYS = new Set([
  "model",
  "prompt",
  "user",
  "metadata",
  ...VIDEO_FIELD_FAMILIES.billing_core,
  ...VIDEO_FIELD_FAMILIES.resolution,
  ...VIDEO_FIELD_FAMILIES.tier,
  ...VIDEO_FIELD_FAMILIES.audio,
]);
/** Exact top-level JSON members skipped by the external URI scanner (validated separately or stripped by `gray-lane-rewrites-v2`). */
const JSON_URL_SCAN_SKIP_EXACT = new Set([
  "model",
  "prompt",
  "seconds",
  "size",
  "user",
  "safety_identifier",
  "provider",
]);

export interface VideoSelectorPlan {
  readonly selectors: readonly string[];
  readonly strictSelectors: boolean;
  readonly strictSelectorDetail?: { readonly param: string; readonly summary: string };
}

/** The fields of a create request, validated. */
interface VideoFields {
  readonly model: string;
  readonly prompt: string;
  readonly seconds: bigint | undefined;
  readonly size: string | undefined;
  /** A sniffed PNG, JPEG or WebP image as a `data:` URI (legacy non-entry mode only). */
  readonly inputReference: string | undefined;
  readonly pricing?: VideoPricingModifiers;
}

/**
 * `entry`: as the confidential entry serves a create on a provider's own API (docs/design/standard-media-at-entry.md
 * section 2.7 and docs/design/video-protocol-v2.4.md). Core fields, reference images, pricing modifiers, billing
 * aliases, and URL isolation are validated while benign top-level extensions and `metadata` pass through in the
 * client's original bytes (`gray-lane-rewrites-v2` unchanged). The returned `ApiRequest` keeps only what hold sizing
 * and routing need (`model`, `seconds`, `size`, selectors), never prompts, `metadata`, or images.
 */
export function decodeVideo(received: Received, entry = false): ApiRequest {
  const parsed = received.kind === "json" ? jsonFields(received.value, entry) : formFields(received.parts, entry);
  if (entry) {
    const kept: JsonObject = { model: parsed.model };
    if (parsed.seconds !== undefined) kept.seconds = parsed.seconds.toString();
    if (parsed.size !== undefined) kept.size = parsed.size;
    const plan = videoSelectors(parsed.size, parsed.pricing ?? EMPTY_VIDEO_PRICING);
    return {
      model: parsed.model,
      stream: false,
      selectors: plan.selectors,
      ...(plan.strictSelectors ? { strictSelectors: true, strictSelectorDetail: plan.strictSelectorDetail } : {}),
      bound: { inputTokens: 0n, outputTokens: 0n, units: parsed.seconds ?? DEFAULT_RESERVED_SECONDS },
      body: { kind: "json", value: kept },
    };
  }
  const body: JsonObject = { model: parsed.model, prompt: parsed.prompt };
  if (parsed.seconds !== undefined) body.seconds = parsed.seconds.toString();
  if (parsed.size !== undefined) body.size = parsed.size;
  if (parsed.inputReference !== undefined) body.input_reference = parsed.inputReference;
  // A reference sent as a deferred file is in the body by its marker; the request keeps the file.
  const deferred = received.kind === "form" ? received.parts.filter((p) => p.name === "input_reference" && isDeferred(p)) : [];
  return {
    model: parsed.model,
    stream: false,
    selectors: parsed.size !== undefined && validSelector(parsed.size) ? [parsed.size] : [],
    bound: { inputTokens: 0n, outputTokens: 0n, units: parsed.seconds ?? DEFAULT_RESERVED_SECONDS },
    body: { kind: "json", value: body },
    ...(deferred.length > 0 ? { deferred } : {}),
  };
}

/**
 * Builds canonical `unit_prices` selectors for a video request from `(size, resolution, tier, audio)`.
 * Canonical segment order is `size:resolution:tier:audioTag` (`audio` or `no_audio`).
 *
 * When any strict modifier is present (`resolution`, a non-base `tier`, or `audio === true`), every
 * candidate selector preserves all active strict modifiers and `strictSelectors` is true so `unitPriceOf`
 * never falls back to bare `size` or `*`. When no strict modifier is present, base modifiers (`std`,
 * `no_audio`) are tried before bare `size` and `*`.
 */
export function videoSelectors(size: string | undefined, pricing: VideoPricingModifiers): VideoSelectorPlan {
  const normalizedSize = size !== undefined && validSelector(size) ? size : undefined;
  const resolution = pricing.resolution;
  const tier = pricing.tier;
  const isStrictTier = tier !== undefined && !BASE_VIDEO_TIERS.has(tier);
  const audioTag = pricing.audio === true ? "audio" : pricing.audio === false ? "no_audio" : undefined;
  const strictAudio = pricing.audio === true;
  const strict = resolution !== undefined || isStrictTier || strictAudio;

  const out: string[] = [];
  const push = (parts: readonly (string | undefined)[]): void => {
    const joined = parts.filter((p): p is string => p !== undefined).join(":");
    if (joined.length > 0 && validSelector(joined) && !out.includes(joined)) out.push(joined);
  };

  if (strict) {
    // Preserve every active strict modifier on every candidate; try explicit base modifiers first if also specified.
    const allWithBase = [resolution, tier, audioTag];
    const strictOnly = [resolution, isStrictTier ? tier : undefined, strictAudio ? "audio" : undefined];
    if (normalizedSize !== undefined) {
      push([normalizedSize, ...allWithBase]);
      push([normalizedSize, ...strictOnly]);
    }
    push(allWithBase);
    push(strictOnly);

    const summaryParts: string[] = [];
    if (resolution !== undefined) summaryParts.push(`resolution=${resolution}`);
    if (isStrictTier && tier !== undefined) summaryParts.push(`${pricing.tierField ?? "mode"}=${tier}`);
    if (strictAudio) summaryParts.push(`${pricing.audioField ?? "generate_audio"}=true`);
    const param = strictAudio
      ? (pricing.audioField ?? "generate_audio")
      : isStrictTier
        ? (pricing.tierField ?? "mode")
        : "resolution";
    return {
      selectors: out,
      strictSelectors: true,
      strictSelectorDetail: { param, summary: summaryParts.join(", ") },
    };
  }

  // Standard/base request: prefer explicit base-tier/silent keys when priced, then fall back to `size` and `*`.
  if (normalizedSize !== undefined) {
    if (tier !== undefined && audioTag !== undefined) push([normalizedSize, tier, audioTag]);
    if (tier !== undefined) push([normalizedSize, tier]);
    if (audioTag !== undefined) push([normalizedSize, audioTag]);
  }
  if (tier !== undefined && audioTag !== undefined) push([tier, audioTag]);
  if (tier !== undefined) push([tier]);
  if (audioTag !== undefined) push([audioTag]);
  if (normalizedSize !== undefined) push([normalizedSize]);
  return { selectors: out, strictSelectors: false };
}

function jsonFields(body: Json, entry: boolean): VideoFields {
  if (!isObject(body)) throw invalid("invalid_protocol_request");
  if (!entry) {
    if (Object.keys(body).some((k) => !LEGACY_FIELDS.includes(k))) throw invalid("unsupported_request_field");
    const text = (name: string): string | undefined => {
      const v = get(body, name);
      if (v === undefined || v === null) return undefined;
      if (typeof v === "string") return v;
      throw invalid("invalid_request_field");
    };
    const seconds = parseJsonSeconds(get(body, "seconds"));
    const referenceText = text("input_reference");
    const inputReference = referenceText === undefined ? undefined : referenceFromText(referenceText);
    return fields(jsonModel(body), text("prompt"), seconds, text("size"), inputReference);
  }

  // Entry mode (v2.4): normalize every top-level key before billing-alias, conflict, modifier, image, and URL checks.
  const topScope = indexNormalizedJsonScope(body, undefined);
  assertScopeBillingAliases(topScope, false);

  const text = (name: string): string | undefined => {
    const v = get(body, name);
    if (v === undefined || v === null) return undefined;
    if (typeof v === "string") return v;
    throw invalid("invalid_request_field").withParam(name);
  };
  const model = jsonModel(body);
  const seconds = parseJsonSeconds(get(body, "seconds"));
  // Validate linking fields if present so entryOps can strip them safely.
  text("user");
  text("safety_identifier");

  // Validate single and multi-reference image fields (all inline base64 / data: URIs, at most MAX_VIDEO_INPUT_IMAGES).
  validateJsonImages(topScope);

  // Validate metadata (optional JSON object) and inspect both top-level and metadata for conflicts, billing aliases, pricing, and URLs.
  const metaEntry = topScope.get("metadata");
  let metaScope: NormalizedVideoScope<Json> | undefined;
  if (metaEntry !== undefined && metaEntry.value !== null) {
    if (!isObject(metaEntry.value)) {
      throw invalid("invalid_request_field").withParam(metaEntry.rawKey).withMessage("`metadata` must be a JSON object.");
    }
    metaScope = indexNormalizedJsonScope(metaEntry.value, metaEntry.rawKey);
    assertScopeBillingAliases(metaScope, true);
    validateVideoFieldValue(metaEntry.value, metaEntry.rawKey, false);
  }
  for (const entry of topScope.values()) {
    if (JSON_URL_SCAN_SKIP_EXACT.has(entry.rawKey) || JSON_IMAGE_KEYS.has(entry.normalizedKey) || entry.normalizedKey === "metadata") continue;
    validateVideoFieldValue(entry.value, entry.rawKey, false);
  }
  const pricing = extractVideoPricingModifiers(topScope, metaScope, false);
  return { ...fields(model, text("prompt"), seconds, text("size"), undefined), pricing };
}

function formFields(parts: readonly FormPart[], entry: boolean): VideoFields {
  if (!entry) {
    if (parts.some((p) => !LEGACY_FIELDS.includes(p.name))) throw invalid("unsupported_request_field");
    const references = parts.filter((p) => p.name === "input_reference");
    if (references.length > 1) throw invalid("duplicate_form_field");
    let inputReference: string | undefined;
    if (references.length === 1) {
      const part = references[0] as FormPart;
      const text = partText(part);
      inputReference = text !== undefined ? referenceFromText(text) : referenceFile(part);
    }
    const model = formText(parts, "model");
    if (model === undefined || model.length === 0) throw invalid("invalid_protocol_request");
    const secondsText = formText(parts, "seconds");
    const seconds = secondsText === undefined ? undefined : secondsOf(secondsText);
    formText(parts, "user");
    return fields(model, formText(parts, "prompt"), seconds, formText(parts, "size"), inputReference);
  }

  // Entry mode (v2.4): normalize every part name and check normalized-key conflicts up front (matching JSON),
  // then run billing-alias, image, metadata, URL, and pricing checks.
  const normalizedNames = normalizeFormFieldNames(parts);
  let imageCount = 0;
  let hasLastFrame = false;
  let hasEndReference = false;
  const seenSingular = new Set<string>();
  const topScope = new Map<string, NormalizedVideoField<string>>();

  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i] as FormPart;
    const rawName = part.name;
    const norm = normalizedNames[i] as string;
    const { baseKey } = videoFieldFamilyOf(norm);

    if (baseKey === "provider") {
      throw invalid("unsupported_request_field")
        .withParam(rawName)
        .withMessage("Put routing preferences in the `x-gray-routing` header on a multipart form, not a `provider` field.");
    }
    if (baseKey === "safetyidentifier") {
      throw invalid("unsupported_request_field")
        .withParam(rawName)
        .withMessage("This API's form takes no `safety_identifier` field at this address. Leave it out.");
    }
    assertVideoKeyAllowed(rawName, norm, false);
    if (norm !== baseKey && FORM_SINGULAR_TEXT_KEYS.has(baseKey)) {
      throw invalid("invalid_request_field")
        .withParam(rawName)
        .withMessage(`\`${rawName}\` must be sent as a singular form field, not an array field.`);
    }

    if (FORM_SINGULAR_IMAGE_KEYS.has(norm)) {
      if (seenSingular.has(norm)) throw invalid("duplicate_form_field").withParam(rawName);
      seenSingular.add(norm);
      if (norm === "lastframe") hasLastFrame = true;
      if (norm === "endreference") hasEndReference = true;
      validateFormImagePart(part);
      imageCount += 1;
      continue;
    }
    if (FORM_ARRAY_IMAGE_KEYS.has(norm)) {
      validateFormImagePart(part);
      imageCount += 1;
      continue;
    }

    // Any field outside the known image fields must be a UTF-8 text part, never an unvalidated binary file upload.
    const text = part.fileName !== undefined ? undefined : partText(part);
    if (text === undefined) {
      throw invalid("unsupported_request_field")
        .withParam(rawName)
        .withMessage(`Multipart file uploads on /v1/videos are only accepted on reference image fields (\`input_reference\`, \`input_reference[]\`, \`last_frame\`, \`end_reference\`, \`reference_images[]\`).`);
    }
    if (FORM_SINGULAR_TEXT_KEYS.has(norm)) {
      if (seenSingular.has(norm)) throw invalid("duplicate_form_field").withParam(rawName);
      seenSingular.add(norm);
      topScope.set(norm, { rawKey: rawName, normalizedKey: norm, value: text });
      // Non-canonical `Prompt` (not exact `prompt`) is still subject to URL isolation.
      if (norm === "prompt" && rawName !== "prompt") validateVideoFieldValue(text, rawName, true);
    } else {
      // Unknown text extension field: enforce URL isolation on raw text and on any JSON object/array string.
      validateVideoFieldValue(text, rawName, true);
    }
  }

  if (hasLastFrame && hasEndReference) {
    throw invalid("invalid_request_field").withParam("end_reference").withMessage("Send either `last_frame` or `end_reference`, not both.");
  }
  if (imageCount > MAX_VIDEO_INPUT_IMAGES) {
    throw invalid("invalid_input_reference").withMessage(`At most ${MAX_VIDEO_INPUT_IMAGES} reference images may be sent per video request.`);
  }

  const exactTop = (name: string): string | undefined => {
    const entry = topScope.get(name);
    return entry !== undefined && entry.rawKey === name ? entry.value : undefined;
  };
  const model = exactTop("model");
  if (model === undefined || model.length === 0) throw invalid("invalid_protocol_request");
  const secondsText = exactTop("seconds");
  const seconds = secondsText === undefined ? undefined : secondsOf(secondsText);

  let metaScope: NormalizedVideoScope<Json> | undefined;
  const rawMetadataEntry = topScope.get("metadata");
  if (rawMetadataEntry !== undefined && rustTrim(rawMetadataEntry.value).length > 0) {
    let parsedMeta: Json;
    try {
      parsedMeta = parseStrict(rawMetadataEntry.value);
    } catch {
      throw invalid("invalid_request_field").withParam(rawMetadataEntry.rawKey).withMessage("`metadata` must be a valid JSON object.");
    }
    if (!isObject(parsedMeta)) {
      throw invalid("invalid_request_field").withParam(rawMetadataEntry.rawKey).withMessage("`metadata` must be a JSON object.");
    }
    metaScope = indexNormalizedJsonScope(parsedMeta, rawMetadataEntry.rawKey);
    assertScopeBillingAliases(metaScope, true);
    validateVideoFieldValue(parsedMeta, rawMetadataEntry.rawKey, false);
  }

  const pricing = extractVideoPricingModifiers(topScope, metaScope, true);
  return { ...fields(model, exactTop("prompt"), seconds, exactTop("size"), undefined), pricing };
}

function parseJsonSeconds(s: Json | undefined): bigint | undefined {
  if (s === undefined || s === null) return undefined;
  if (typeof s === "bigint" || typeof s === "number") {
    if (typeof s !== "bigint" || s < 1n || s > 600n) throw invalid("invalid_seconds");
    return s;
  }
  if (typeof s === "string") return secondsOf(s);
  throw invalid("invalid_seconds");
}

function validateJsonImages(topScope: NormalizedVideoScope<Json>): void {
  let count = 0;
  const checkSingle = (norm: string): boolean => {
    const entry = topScope.get(norm);
    if (entry === undefined || entry.value === null) return false;
    if (typeof entry.value !== "string") throw invalid("invalid_input_reference").withParam(entry.rawKey);
    referenceFromText(entry.value);
    count += 1;
    return true;
  };
  checkSingle("inputreference");
  const hasLast = checkSingle("lastframe");
  const hasEnd = checkSingle("endreference");
  if (hasLast && hasEnd) {
    const endKey = topScope.get("endreference")?.rawKey ?? "end_reference";
    throw invalid("invalid_request_field").withParam(endKey).withMessage("Send either `last_frame` or `end_reference`, not both.");
  }
  for (const norm of ["inputreferences", "referenceimages"] as const) {
    const entry = topScope.get(norm);
    if (entry === undefined || entry.value === null) continue;
    if (!Array.isArray(entry.value)) throw invalid("invalid_input_reference").withParam(entry.rawKey);
    for (const item of entry.value) {
      if (typeof item !== "string") throw invalid("invalid_input_reference").withParam(entry.rawKey);
      count += 1;
      if (count > MAX_VIDEO_INPUT_IMAGES) {
        throw invalid("invalid_input_reference").withParam(entry.rawKey).withMessage(`At most ${MAX_VIDEO_INPUT_IMAGES} reference images may be sent per video request.`);
      }
      referenceFromText(item);
    }
  }
  if (count > MAX_VIDEO_INPUT_IMAGES) {
    throw invalid("invalid_input_reference").withMessage(`At most ${MAX_VIDEO_INPUT_IMAGES} reference images may be sent per video request.`);
  }
}

function validateFormImagePart(part: FormPart): void {
  const text = part.fileName !== undefined ? undefined : partText(part);
  if (text === undefined) referenceHead(part);
  else referenceFromText(text);
}

function fields(model: string, prompt: string | undefined, seconds: bigint | undefined, size: string | undefined, inputReference: string | undefined): VideoFields {
  if (prompt === undefined || rustTrim(prompt).length === 0) throw invalid("prompt_required");
  let count = 0;
  for (const _ of prompt) count += 1;
  if (count > MAX_PROMPT_CHARS) throw invalid("prompt_too_long");
  return { model, prompt, seconds, size: size === undefined ? undefined : normalSize(size), inputReference };
}

/** `seconds` as a decimal string within 1..=600. */
function secondsOf(text: string): bigint {
  if (!/^[0-9]+$/.test(text)) throw invalid("invalid_seconds");
  const n = BigInt(text);
  if (n < 1n || n > 600n) throw invalid("invalid_seconds");
  return n;
}

/** `normal_size`: `WIDTHxHEIGHT`, lowercased (ASCII), each side 2 to 5 digits without a leading zero. */
export function normalSize(size: string): string {
  const s = size.replace(/[A-Z]/g, (c) => c.toLowerCase());
  const x = s.indexOf("x");
  const side = (d: string) => d.length >= 2 && d.length <= 5 && /^[0-9]+$/.test(d) && !d.startsWith("0");
  if (x < 0 || !side(s.slice(0, x)) || !side(s.slice(x + 1))) throw invalid("invalid_size");
  return s;
}

/** A reference image given as text: a `data:` URI or bare base64. Gray fetches no URLs on a customer's behalf. */
function referenceFromText(text: string): string {
  let encoded = text;
  if (text.startsWith("data:")) {
    const uri = text.slice(5);
    const comma = uri.indexOf(",");
    if (comma < 0) throw invalid("invalid_input_reference");
    if (!uri.slice(0, comma).endsWith(";base64")) throw invalid("invalid_input_reference");
    encoded = uri.slice(comma + 1);
  } else if (isForbiddenExternalUri(text)) {
    throw invalid("unsupported_input_reference");
  }
  if (new TextEncoder().encode(encoded).length > Math.ceil(MAX_REFERENCE_BYTES / 3) * 4) throw invalid("input_reference_too_large");
  const bytes = base64Decode(encoded);
  if (bytes === undefined) throw invalid("invalid_input_reference");
  return referenceImage(bytes);
}

/** A PNG, JPEG or WebP image as a `data:` URI of its sniffed type. */
function referenceImage(bytes: Uint8Array): string {
  if (bytes.length > MAX_REFERENCE_BYTES) throw invalid("input_reference_too_large");
  const sniffed = sniffImage(bytes);
  if (sniffed === undefined) throw invalid("unsupported_input_reference");
  return `data:${sniffed[0]};base64,${base64Encode(bytes)}`;
}

/**
 * A reference file as `referenceImage` makes its `data:` URI: checked by its whole size and sniffed
 * by its head; a deferred file's base64 ends in its marker (`partBase64`), for the gateway to stream
 * the rest of it in.
 */
function referenceFile(part: FormPart): string {
  if (partSize(part) > MAX_REFERENCE_BYTES) throw invalid("input_reference_too_large");
  const sniffed = sniffImage(part.data);
  if (sniffed === undefined) throw invalid("unsupported_input_reference");
  return `data:${sniffed[0]};base64,${partBase64(part)}`;
}

/** A reference file's checks alone, as `referenceFile` makes them: its whole size and its head's type. */
function referenceHead(part: FormPart): void {
  if (partSize(part) > MAX_REFERENCE_BYTES) throw invalid("input_reference_too_large");
  if (sniffImage(part.data) === undefined) throw invalid("unsupported_input_reference");
}

/** The media type and file extension of a PNG, JPEG or WebP image. */
function sniffImage(bytes: Uint8Array): readonly [string, string] | undefined {
  const starts = (sig: readonly number[]) => sig.every((b, i) => bytes[i] === b);
  if (starts([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return ["image/png", "png"];
  if (starts([0xff, 0xd8, 0xff])) return ["image/jpeg", "jpg"];
  if (bytes.length >= 12 && starts([0x52, 0x49, 0x46, 0x46]) && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) {
    return ["image/webp", "webp"];
  }
  return undefined;
}

/**
 * `base64_decode`: standard or URL-safe base64, padded or not, without whitespace. The checks are
 * Rust's (at most two `=`, only on a multiple of four, no data length of 4k+1, the two alphabets'
 * characters only); the decode is the platform's `atob` (which ignores bits past the last byte, as
 * Rust's decoder does) after mapping the URL-safe characters to the standard ones.
 */
export function base64Decode(text: string): Uint8Array | undefined {
  const data = text.replace(/=+$/, "");
  const padding = text.length - data.length;
  if (padding > 2 || (padding > 0 && text.length % 4 !== 0) || data.length % 4 === 1) return undefined;
  if (!/^[A-Za-z0-9+/_-]*$/.test(data)) return undefined;
  try {
    const binary = atob(data.replaceAll("-", "+").replaceAll("_", "/"));
    return Uint8Array.from(binary, (c) => c.charCodeAt(0));
  } catch {
    return undefined;
  }
}

/** `serviceable`: drops the routes without a unit price for the request's selectors. */
export function serviceableVideo(routes: readonly MediaRoute[]): MediaRoute[] {
  return routes.filter((r) => r.billsUnits === true);
}

export type { Protocol };
