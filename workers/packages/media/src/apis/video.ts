/**
 * Video generation in OpenAI's video API shape: `POST /v1/videos` starts a job (this module),
 * `GET /v1/videos/{id}` reads it, `GET /v1/videos/{id}/content` downloads the result, and
 * `GET /v1/videos` / `DELETE /v1/videos/{id}` list and hide jobs (crates/gray-gateway/src/apis/video.rs;
 * its module docs give the billing design). A route serves the job from the provider's own videos
 * API. Customers only ever see Gray's job id.
 *
 * Billing: per output second at the serving offer's unit price for the request's selectors
 * (size, resolution, mode/quality/tier, input modality, and audio; docs/design/video-protocol-v2.5.md),
 * plus optional additive input-media surcharges (`input_unit_prices`).
 * Standard requests fall back to `*`; requests with explicit elevated modifiers (`resolution`,
 * inferred elevated resolution on offers that price resolution tiers, non-base `mode`/`quality`/`tier`,
 * elevated/unpriced input modality on offers that price modalities, or `generate_audio`/`with_audio`/
 * `audio`/`enable_audio: true`, matched after normalizing keys to lowercase without `_` or `-`) require
 * a matching selector so unpriced offers never underbill, matching text models' `service_tiers` routing.
 * The request reserves its `seconds` (`DEFAULT_RESERVED_SECONDS` when absent). Once the provider accepts
 * the job, the hold belongs to the job, which settles it once from its terminal state.
 */
import { type Protocol, rustTrim } from "@gray/protocol";
import { type Json, type JsonObject, get, isObject, parseStrict } from "@gray/json";
import { formText, invalid, jsonModel } from "./common.ts";
import { base64Encode } from "./egress.ts";
import { validSelector } from "./image-selectors.ts";
import {
  type ApiRequest,
  type FormPart,
  type MediaRoute,
  type Received,
  type UnmeasuredInputClip,
  type VideoInputMediaBounds,
  type VideoInputModality,
  type VideoPricingContext,
  type VideoResolutionTier,
  isDeferred,
  partBase64,
  partSize,
  partText,
} from "./types.ts";
import {
  measureAudioDurationSeconds,
  measureInputVideoDurationSeconds,
  sniffAudio,
  sniffImage,
  sniffVideo,
} from "./media-duration.ts";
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

export { VIDEO_FIELD_FAMILIES, isForbiddenExternalUri, normalizeVideoFieldKey, sniffAudio, sniffVideo, type VideoPricingModifiers };

/** Seconds reserved when the request names none: covers 10s-15s default-duration flagship video models (Video Protocol v2.5). */
export const DEFAULT_RESERVED_SECONDS = 15n;
/** Largest reference image, decoded (20 MiB; Video Protocol v2.5). */
export const MAX_REFERENCE_BYTES = 20 * 1024 * 1024;
/** Most reference images one video create request may carry across all image fields (Video Protocol v2.5). */
export const MAX_VIDEO_INPUT_IMAGES = 9;
/** Most reference videos one video create request may carry across all reference video fields (Video Protocol v2.5). */
export const MAX_VIDEO_INPUT_VIDEOS = 3;
/** Largest reference video part, decoded (50 MiB; Video Protocol v2.5). */
export const MAX_REFERENCE_VIDEO_BYTES = 50 * 1024 * 1024;
/** Most reference audio clips one video create request may carry across all reference audio fields (Video Protocol v2.5). */
export const MAX_VIDEO_INPUT_AUDIO = 3;
/** Largest reference audio part, decoded (20 MiB; Video Protocol v2.5). */
export const MAX_REFERENCE_AUDIO_BYTES = 20 * 1024 * 1024;
/** Longest prompt a create may carry, in characters (Unicode scalar values). */
export const MAX_PROMPT_CHARS = 32_000;
/** Largest answer read to a video create; the video check reads its probe's create under the same bound (crates/gray-protocol/src/video_limits.rs). */
export const VIDEO_CREATE_RESPONSE_BYTES = 1024 * 1024;
/** Largest answer read to one video poll or delete (video_limits.rs). */
export const VIDEO_POLL_RESPONSE_BYTES = 4 * 1024 * 1024;
/** Bound on one video poll or delete exchange, connecting and reading the whole answer (video_limits.rs, 15 s). */
export const VIDEO_POLL_TIMEOUT_MS = 15_000;

/** Canonical resolution tiers ordered from lowest to highest short-edge tier. */
export const VIDEO_RESOLUTION_TIERS: readonly VideoResolutionTier[] = ["480p", "540p", "720p", "768p", "1080p", "2k", "4k"];
const VIDEO_RESOLUTION_RANK: ReadonlyMap<string, number> = new Map(VIDEO_RESOLUTION_TIERS.map((tier, idx) => [tier, idx + 1]));
/** Elevated resolution tiers that must never fall back to `*` when an offer declares resolution-tier pricing. */
export const ELEVATED_VIDEO_RESOLUTIONS: ReadonlySet<VideoResolutionTier> = new Set(["1080p", "2k", "4k"]);

/** Canonical input modalities ordered from base to most resource-intensive conditioning. */
export const VIDEO_INPUT_MODALITIES: readonly VideoInputModality[] = ["t2v", "i2v", "ref2v", "v2v"];
const VIDEO_MODALITY_RANK: ReadonlyMap<string, number> = new Map(VIDEO_INPUT_MODALITIES.map((mod, idx) => [mod, idx]));

/**
 * Maps a canonical `WIDTHxHEIGHT` size to its standard video resolution tier by short edge, rounding DOWN
 * (a tier applies only when `shortEdge >= tierHeight`, and sizes with `shortEdge < 480` return `null`).
 */
export function resolutionTierFromSize(size: string): VideoResolutionTier | null {
  const match = /^([1-9][0-9]{1,4})[xX]([1-9][0-9]{1,4})$/.exec(size);
  if (match === null) return null;
  const width = Number(match[1]);
  const height = Number(match[2]);
  const shortEdge = Math.min(width, height);
  if (shortEdge >= 2160) return "4k";
  if (shortEdge >= 1440) return "2k";
  if (shortEdge >= 1080) return "1080p";
  if (shortEdge >= 768) return "768p";
  if (shortEdge >= 720) return "720p";
  if (shortEdge >= 540) return "540p";
  if (shortEdge >= 480) return "480p";
  return null;
}

/** Monotonic rank of a known video resolution tier (`480p`..`4k`), or null for unrecognized tokens. */
export function videoResolutionRank(token: string): number | null {
  return VIDEO_RESOLUTION_RANK.get(token.toLowerCase()) ?? null;
}

/** Monotonic rank of a known video input modality (`t2v`..`v2v`), or null for unrecognized tokens. */
export function videoModalityRank(token: string): number | null {
  return VIDEO_MODALITY_RANK.get(token.toLowerCase()) ?? null;
}

/**
 * Pure total classifier for canonical video input modality:
 * - `v2v` when any reference video is attached
 * - `ref2v` when any reference audio is attached, `reference_images`/`input_references` carries an image, or more than 2 reference images are attached
 * - `i2v` when 1 or 2 reference images are attached without `reference_images`/`input_references` (covers single image and `first_frame` + `last_frame` / `end_reference`)
 * - `t2v` when no reference media is attached
 */
export function videoInputModality(input: {
  readonly inputImages: number;
  readonly inputVideos: number;
  readonly inputAudio: number;
  readonly hasReferenceImagesField?: boolean;
}): VideoInputModality {
  if (input.inputVideos > 0) return "v2v";
  if (input.inputAudio > 0 || input.hasReferenceImagesField === true || input.inputImages > 2) return "ref2v";
  if (input.inputImages >= 1 && input.inputImages <= 2) return "i2v";
  return "t2v";
}

/** Whether a multipart field name carries a reference video or reference audio clip whose full bytes should be retained zero-copy for duration measurement. */
export function isVideoReferenceMediaFormField(rawName: string): boolean {
  const norm = normalizeVideoFieldKey(rawName);
  return (
    FORM_SINGULAR_VIDEO_KEYS.has(norm) ||
    FORM_ARRAY_VIDEO_KEYS.has(norm) ||
    FORM_SINGULAR_AUDIO_KEYS.has(norm) ||
    FORM_ARRAY_AUDIO_KEYS.has(norm)
  );
}

/** Legacy closed field list for non-entry (`entry = false`) decoding kept for Rust conformance fixtures. */
const LEGACY_FIELDS = ["model", "prompt", "seconds", "size", "input_reference", "user"];

/** Normalized multipart form fields that carry binary or text reference images. */
const FORM_SINGULAR_IMAGE_KEYS = new Set(["inputreference", "firstframe", "lastframe", "endreference"]);
const FORM_ARRAY_IMAGE_KEYS = new Set(["inputreference[]", "referenceimages", "referenceimages[]"]);
/** Normalized multipart form fields that carry binary or text reference videos. */
const FORM_SINGULAR_VIDEO_KEYS = new Set(["inputvideo"]);
const FORM_ARRAY_VIDEO_KEYS = new Set(["referencevideos", "referencevideos[]"]);
/** Normalized multipart form fields that carry binary or text reference audio. */
const FORM_SINGULAR_AUDIO_KEYS = new Set(["inputaudio"]);
const FORM_ARRAY_AUDIO_KEYS = new Set(["referenceaudio", "referenceaudio[]"]);
/** Normalized JSON fields that carry inline reference images (`data:` URIs or bare base64). */
const JSON_IMAGE_KEYS = new Set(["inputreference", "firstframe", "lastframe", "endreference", "inputreferences", "referenceimages"]);
/** Normalized JSON fields that carry inline reference videos (`data:` URIs or bare base64). */
const JSON_VIDEO_KEYS = new Set(["inputvideo", "referencevideos"]);
/** Normalized JSON fields that carry inline reference audio (`data:` URIs or bare base64). */
const JSON_AUDIO_KEYS = new Set(["inputaudio", "referenceaudio"]);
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

export type VideoUnitPriceMatch =
  | { readonly ok: true; readonly selector: string; readonly rate: number }
  | {
      readonly ok: false;
      readonly reason: "unpriced_resolution" | "unpriced_modality" | "unpriced_modifier" | "no_price";
      readonly param: string;
      readonly summary: string;
    };

/** The fields of a create request, validated. */
interface VideoFields {
  readonly model: string;
  readonly prompt: string;
  readonly seconds: bigint | undefined;
  readonly size: string | undefined;
  /** A sniffed PNG, JPEG or WebP image as a `data:` URI (legacy non-entry mode only). */
  readonly inputReference: string | undefined;
  readonly pricing?: VideoPricingModifiers;
  readonly inputMedia?: VideoInputMediaBounds;
  readonly modality?: VideoInputModality;
}

/**
 * `entry`: as the confidential entry serves a create on a provider's own API (docs/design/standard-media-at-entry.md
 * section 2.7 and docs/design/video-protocol-v2.5.md). Core fields, reference images/video/audio, pricing modifiers,
 * billing aliases, and URL isolation are validated while benign top-level extensions and `metadata` pass through in the
 * client's original bytes (`gray-lane-rewrites-v2` unchanged). The returned `ApiRequest` keeps only what hold sizing
 * and routing need (`model`, `seconds`, `size`, selectors, `videoPricing`), never prompts, `metadata`, or reference bytes.
 */
export function decodeVideo(received: Received, entry = false): ApiRequest {
  const parsed = received.kind === "json" ? jsonFields(received.value, entry) : formFields(received.parts, entry);
  if (entry) {
    const pricing = parsed.pricing ?? EMPTY_VIDEO_PRICING;
    const inferredResolution = parsed.size !== undefined ? resolutionTierFromSize(parsed.size) : null;
    // Prevent resolution downgrade bypass: explicit `resolution` cannot be strictly lower than `size`'s inferred tier.
    if (parsed.size !== undefined && pricing.resolution !== undefined && inferredResolution !== null) {
      const explicitRank = videoResolutionRank(pricing.resolution);
      const inferredRank = videoResolutionRank(inferredResolution);
      if (explicitRank !== null && inferredRank !== null && explicitRank < inferredRank) {
        throw invalid("invalid_request_field")
          .withParam("resolution")
          .withMessage(`\`resolution=${pricing.resolution}\` is lower than the resolution implied by \`size=${parsed.size}\` (${inferredResolution}).`);
      }
    }
    const modality: VideoInputModality = parsed.modality ?? "t2v";
    const inputMedia: VideoInputMediaBounds = parsed.inputMedia ?? {
      inputImages: 0,
      inputVideos: 0,
      inputAudio: 0,
      inputVideoSeconds: 0,
      inputAudioSeconds: 0,
    };
    const kept: JsonObject = { model: parsed.model };
    if (parsed.seconds !== undefined) kept.seconds = parsed.seconds.toString();
    if (parsed.size !== undefined) kept.size = parsed.size;
    const plan = videoSelectors(parsed.size, pricing);
    const isStrictTier = pricing.tier !== undefined && !BASE_VIDEO_TIERS.has(pricing.tier);
    const videoPricing: VideoPricingContext = {
      size: parsed.size !== undefined && validSelector(parsed.size) ? parsed.size : null,
      explicitResolution: pricing.resolution ?? null,
      inferredResolution,
      tier: pricing.tier ?? null,
      tierField: pricing.tierField ?? null,
      strictTier: isStrictTier,
      audio: pricing.audio ?? null,
      audioField: pricing.audioField ?? null,
      modality,
      secondsRequested: parsed.seconds ?? null,
      inputMedia,
    };
    return {
      model: parsed.model,
      stream: false,
      selectors: plan.selectors,
      ...(plan.strictSelectors ? { strictSelectors: true, strictSelectorDetail: plan.strictSelectorDetail } : {}),
      videoPricing,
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
 * Builds canonical v2.4 `unit_prices` selectors for a video request from `(size, resolution, tier, audio)`.
 * Used directly by v2.4 offers (`pricing_version` absent); v2.5 offers (`pricing_version: "2.5"`) resolve
 * `size<->resolution` alignment and input modalities through `matchVideoUnitPrice(unitPrices, videoPricing)`.
 */
export function videoSelectors(
  size: string | undefined,
  pricing: VideoPricingModifiers,
): VideoSelectorPlan {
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

/**
 * Resolves the authoritative unit price for a video request against one offer's `unit_prices` map
 * (Video Protocol v2.5 fixes #1 and #2):
 *
 * - Enforces strict `size` <-> `resolution` alignment whenever the offer declares resolution-tier keys:
 *   `size: "1920x1080"` maps to `1080p`, hits `"1920x1080"` or `"1080p"`, and refuses to fall back to `"*"`
 *   when an elevated tier (`1080p`, `2k`, `4k`) or a tier above the offer's highest priced tier is unpriced.
 * - Enforces input-modality pricing (`t2v`, `i2v`, `ref2v`, `v2v`) whenever the offer declares modality keys:
 *   matches the request's derived modality and refuses to fall back to `"*"` for unpriced `ref2v`, `v2v`,
 *   or any modality above the offer's highest priced modality.
 * - Remains 100% backward compatible for offers that declare only `"*"` or exact `WIDTHxHEIGHT` selectors.
 */
export function matchVideoUnitPrice(unitPrices: Readonly<Record<string, number>>, ctx: VideoPricingContext): VideoUnitPriceMatch {
  let maxOfferResRank = 0;
  let offerPricesResolutions = false;
  let maxOfferModRank = -1;
  let offerPricesModalities = false;

  for (const key of Object.keys(unitPrices)) {
    if (key === "*") continue;
    for (const seg of key.split(":")) {
      const r = videoResolutionRank(seg);
      if (r !== null) {
        offerPricesResolutions = true;
        if (r > maxOfferResRank) maxOfferResRank = r;
      }
      const m = videoModalityRank(seg);
      if (m !== null) {
        offerPricesModalities = true;
        if (m > maxOfferModRank) maxOfferModRank = m;
      }
    }
  }

  const strictExplicitRes = ctx.explicitResolution !== null;
  const inferredRank = ctx.inferredResolution !== null ? videoResolutionRank(ctx.inferredResolution) : null;
  const strictInferredRes =
    !strictExplicitRes &&
    ctx.inferredResolution !== null &&
    offerPricesResolutions &&
    (ELEVATED_VIDEO_RESOLUTIONS.has(ctx.inferredResolution) || (inferredRank !== null && inferredRank > maxOfferResRank));
  const strictTier = ctx.strictTier && ctx.tier !== null;
  const modRank = videoModalityRank(ctx.modality) ?? 0;
  const strictModality =
    offerPricesModalities &&
    (ctx.modality === "v2v" || ctx.modality === "ref2v" || modRank > maxOfferModRank);
  const strictAudio = ctx.audio === true;
  const anyStrict = strictExplicitRes || strictInferredRes || strictTier || strictModality || strictAudio;

  const sizeResChoices: (readonly string[])[] = [];
  if (strictExplicitRes && ctx.explicitResolution !== null) {
    if (ctx.size !== null) sizeResChoices.push([ctx.size, ctx.explicitResolution]);
    sizeResChoices.push([ctx.explicitResolution]);
  } else if (ctx.size !== null) {
    if (ctx.inferredResolution !== null) sizeResChoices.push([ctx.size, ctx.inferredResolution]);
    sizeResChoices.push([ctx.size]);
    if (ctx.inferredResolution !== null) sizeResChoices.push([ctx.inferredResolution]);
    if (!strictInferredRes) sizeResChoices.push([]);
  } else {
    sizeResChoices.push([]);
  }

  const tierChoices: (readonly string[])[] = strictTier && ctx.tier !== null
    ? [[ctx.tier]]
    : ctx.tier !== null
      ? [[ctx.tier], []]
      : [[]];
  const modChoices: (readonly string[])[] = strictModality
    ? [[ctx.modality]]
    : offerPricesModalities
      ? [[ctx.modality], []]
      : [[]];
  const audioChoices: (readonly string[])[] = strictAudio
    ? [["audio"]]
    : ctx.audio === false
      ? [["no_audio"], []]
      : [[]];

  for (const sr of sizeResChoices) {
    for (const t of tierChoices) {
      for (const m of modChoices) {
        for (const a of audioChoices) {
          const parts = [...sr, ...t, ...m, ...a];
          if (parts.length === 0) continue;
          const candidate = parts.join(":");
          if (Object.hasOwn(unitPrices, candidate)) {
            return { ok: true, selector: candidate, rate: unitPrices[candidate]! };
          }
        }
      }
    }
  }

  if (!anyStrict && Object.hasOwn(unitPrices, "*")) {
    return { ok: true, selector: "*", rate: unitPrices["*"]! };
  }

  const summaryParts: string[] = [];
  if (strictExplicitRes && ctx.explicitResolution !== null) summaryParts.push(`resolution=${ctx.explicitResolution}`);
  else if (strictInferredRes && ctx.size !== null && ctx.inferredResolution !== null) summaryParts.push(`size=${ctx.size} (${ctx.inferredResolution})`);
  if (strictTier && ctx.tier !== null) summaryParts.push(`${ctx.tierField ?? "mode"}=${ctx.tier}`);
  if (strictModality) summaryParts.push(`modality=${ctx.modality}`);
  if (strictAudio) summaryParts.push(`${ctx.audioField ?? "generate_audio"}=true`);

  if (!anyStrict) {
    return { ok: false, reason: "no_price", param: "model", summary: "no unit price" };
  }
  const reason: "unpriced_resolution" | "unpriced_modality" | "unpriced_modifier" =
    strictInferredRes && !strictTier && !strictAudio && !strictModality
      ? "unpriced_resolution"
      : strictModality && !strictExplicitRes && !strictInferredRes && !strictTier && !strictAudio
        ? "unpriced_modality"
        : "unpriced_modifier";
  const param = strictAudio
    ? (ctx.audioField ?? "generate_audio")
    : strictTier
      ? (ctx.tierField ?? "mode")
      : strictExplicitRes
        ? "resolution"
        : strictInferredRes
          ? "size"
          : "input_reference";
  return { ok: false, reason, param, summary: summaryParts.join(", ") };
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

  // Validate single and multi-reference image, video, and audio fields (all inline base64 / data: URIs).
  const images = validateJsonImages(topScope);
  const unmeasured: UnmeasuredInputClip[] = [];
  const inputVideos = validateJsonVideos(topScope, unmeasured);
  const inputAudio = validateJsonAudio(topScope, unmeasured);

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
    if (
      JSON_URL_SCAN_SKIP_EXACT.has(entry.rawKey) ||
      JSON_IMAGE_KEYS.has(entry.normalizedKey) ||
      JSON_VIDEO_KEYS.has(entry.normalizedKey) ||
      JSON_AUDIO_KEYS.has(entry.normalizedKey) ||
      entry.normalizedKey === "metadata"
    ) continue;
    validateVideoFieldValue(entry.value, entry.rawKey, false);
  }
  const pricing = extractVideoPricingModifiers(topScope, metaScope, false);
  const inputMedia: VideoInputMediaBounds = {
    inputImages: images.count,
    inputVideos: inputVideos.count,
    inputAudio: inputAudio.count,
    inputVideoSeconds: inputVideos.seconds,
    inputAudioSeconds: inputAudio.seconds,
    ...(unmeasured.length > 0 ? { unmeasured } : {}),
  };
  const modality = videoInputModality({ ...inputMedia, hasReferenceImagesField: images.hasReferenceImagesField });
  return { ...fields(model, text("prompt"), seconds, text("size"), undefined), pricing, inputMedia, modality };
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

  // Entry mode (v2.5): normalize every part name and check normalized-key conflicts up front (matching JSON),
  // then run billing-alias, reference media (images/videos/audio), metadata, URL, and pricing checks.
  const normalizedNames = normalizeFormFieldNames(parts);
  let imageCount = 0;
  let videoCount = 0;
  let audioCount = 0;
  let videoSeconds = 0;
  let audioSeconds = 0;
  const unmeasured: UnmeasuredInputClip[] = [];
  const formArrayCounts = new Map<string, number>();
  let hasReferenceImagesField = false;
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
      if (norm === "referenceimages" || norm === "referenceimages[]") hasReferenceImagesField = true;
      validateFormImagePart(part);
      imageCount += 1;
      continue;
    }
    if (FORM_SINGULAR_VIDEO_KEYS.has(norm)) {
      if (seenSingular.has(norm)) throw invalid("duplicate_form_field").withParam(rawName);
      seenSingular.add(norm);
      videoSeconds += validateFormVideoPart(part, rawName, unmeasured, rawName);
      videoCount += 1;
      continue;
    }
    if (FORM_ARRAY_VIDEO_KEYS.has(norm)) {
      videoSeconds += validateFormVideoPart(part, rawName, unmeasured, formClipParam(rawName, formArrayCounts, norm));
      videoCount += 1;
      continue;
    }
    if (FORM_SINGULAR_AUDIO_KEYS.has(norm)) {
      if (seenSingular.has(norm)) throw invalid("duplicate_form_field").withParam(rawName);
      seenSingular.add(norm);
      audioSeconds += validateFormAudioPart(part, rawName, unmeasured, rawName);
      audioCount += 1;
      continue;
    }
    if (FORM_ARRAY_AUDIO_KEYS.has(norm)) {
      audioSeconds += validateFormAudioPart(part, rawName, unmeasured, formClipParam(rawName, formArrayCounts, norm));
      audioCount += 1;
      continue;
    }

    // Any field outside the known reference media fields must be a UTF-8 text part, never an unvalidated binary file upload.
    const text = part.fileName !== undefined ? undefined : partText(part);
    if (text === undefined) {
      throw invalid("unsupported_request_field")
        .withParam(rawName)
        .withMessage(
          "Multipart file uploads on /v1/videos are only accepted on reference media fields (`input_reference`, `input_reference[]`, `first_frame`, `last_frame`, `end_reference`, `reference_images[]`, `input_video`, `reference_videos[]`, `input_audio`, `reference_audio[]`).",
        );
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
  if (videoCount > MAX_VIDEO_INPUT_VIDEOS) {
    throw invalid("invalid_input_reference").withMessage(`At most ${MAX_VIDEO_INPUT_VIDEOS} reference videos may be sent per video request.`);
  }
  if (audioCount > MAX_VIDEO_INPUT_AUDIO) {
    throw invalid("invalid_input_reference").withMessage(`At most ${MAX_VIDEO_INPUT_AUDIO} reference audio clips may be sent per video request.`);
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
  const inputMedia: VideoInputMediaBounds = {
    inputImages: imageCount,
    inputVideos: videoCount,
    inputAudio: audioCount,
    inputVideoSeconds: videoSeconds,
    inputAudioSeconds: audioSeconds,
    ...(unmeasured.length > 0 ? { unmeasured } : {}),
  };
  const modality = videoInputModality({ ...inputMedia, hasReferenceImagesField });
  return { ...fields(model, exactTop("prompt"), seconds, exactTop("size"), undefined), pricing, inputMedia, modality };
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

function validateJsonImages(topScope: NormalizedVideoScope<Json>): { readonly count: number; readonly hasReferenceImagesField: boolean } {
  let count = 0;
  let hasReferenceImagesField = false;
  const checkSingle = (norm: string): boolean => {
    const entry = topScope.get(norm);
    if (entry === undefined || entry.value === null) return false;
    if (typeof entry.value !== "string") throw invalid("invalid_input_reference").withParam(entry.rawKey);
    referenceFromText(entry.value);
    count += 1;
    return true;
  };
  checkSingle("inputreference");
  checkSingle("firstframe");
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
    if (entry.value.length > 0) hasReferenceImagesField = true;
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
  return { count, hasReferenceImagesField };
}

function ceilMeasuredSeconds(seconds: number | null): number {
  return seconds !== null && Number.isFinite(seconds) && seconds > 0 ? Math.ceil(seconds) : 0;
}

function validateJsonVideos(topScope: NormalizedVideoScope<Json>, unmeasured: UnmeasuredInputClip[]): { readonly count: number; readonly seconds: number } {
  let count = 0;
  let seconds = 0;
  const single = topScope.get("inputvideo");
  if (single !== undefined && single.value !== null) {
    if (typeof single.value !== "string") throw invalid("invalid_input_reference").withParam(single.rawKey);
    seconds += referenceVideoFromText(single.value, single.rawKey, unmeasured);
    count += 1;
  }
  const multi = topScope.get("referencevideos");
  if (multi !== undefined && multi.value !== null) {
    if (!Array.isArray(multi.value)) throw invalid("invalid_input_reference").withParam(multi.rawKey);
    // The clip's index is its place in this array; `count` also counts the single field beside it.
    for (const [index, item] of multi.value.entries()) {
      if (typeof item !== "string") throw invalid("invalid_input_reference").withParam(multi.rawKey);
      count += 1;
      if (count > MAX_VIDEO_INPUT_VIDEOS) {
        throw invalid("invalid_input_reference").withParam(multi.rawKey).withMessage(`At most ${MAX_VIDEO_INPUT_VIDEOS} reference videos may be sent per video request.`);
      }
      seconds += referenceVideoFromText(item, multi.rawKey, unmeasured, `${multi.rawKey}[${index}]`);
    }
  }
  if (count > MAX_VIDEO_INPUT_VIDEOS) {
    throw invalid("invalid_input_reference").withMessage(`At most ${MAX_VIDEO_INPUT_VIDEOS} reference videos may be sent per video request.`);
  }
  return { count, seconds };
}

function validateJsonAudio(topScope: NormalizedVideoScope<Json>, unmeasured: UnmeasuredInputClip[]): { readonly count: number; readonly seconds: number } {
  let count = 0;
  let seconds = 0;
  const single = topScope.get("inputaudio");
  if (single !== undefined && single.value !== null) {
    if (typeof single.value !== "string") throw invalid("invalid_input_reference").withParam(single.rawKey);
    seconds += referenceAudioFromText(single.value, single.rawKey, unmeasured);
    count += 1;
  }
  const multi = topScope.get("referenceaudio");
  if (multi !== undefined && multi.value !== null) {
    if (!Array.isArray(multi.value)) throw invalid("invalid_input_reference").withParam(multi.rawKey);
    // The clip's index is its place in this array; `count` also counts the single field beside it.
    for (const [index, item] of multi.value.entries()) {
      if (typeof item !== "string") throw invalid("invalid_input_reference").withParam(multi.rawKey);
      count += 1;
      if (count > MAX_VIDEO_INPUT_AUDIO) {
        throw invalid("invalid_input_reference").withParam(multi.rawKey).withMessage(`At most ${MAX_VIDEO_INPUT_AUDIO} reference audio clips may be sent per video request.`);
      }
      seconds += referenceAudioFromText(item, multi.rawKey, unmeasured, `${multi.rawKey}[${index}]`);
    }
  }
  if (count > MAX_VIDEO_INPUT_AUDIO) {
    throw invalid("invalid_input_reference").withMessage(`At most ${MAX_VIDEO_INPUT_AUDIO} reference audio clips may be sent per video request.`);
  }
  return { count, seconds };
}

function validateFormImagePart(part: FormPart): void {
  const text = part.fileName !== undefined ? undefined : partText(part);
  if (text === undefined) referenceHead(part);
  else referenceFromText(text);
}

function validateFormVideoPart(part: FormPart, param: string, unmeasured: UnmeasuredInputClip[], clip: string): number {
  const text = part.fileName !== undefined ? undefined : partText(part);
  if (text === undefined) return referenceVideoHead(part, param, unmeasured, clip);
  return referenceVideoFromText(text, param, unmeasured, clip);
}

function validateFormAudioPart(part: FormPart, param: string, unmeasured: UnmeasuredInputClip[], clip: string): number {
  const text = part.fileName !== undefined ? undefined : partText(part);
  if (text === undefined) return referenceAudioHead(part, param, unmeasured, clip);
  return referenceAudioFromText(text, param, unmeasured, clip);
}

/** A form array field's clip, by its index among the parts of that field: `reference_videos[]` -> `reference_videos[1]`. */
function formClipParam(rawName: string, counts: Map<string, number>, norm: string): string {
  const index = counts.get(norm) ?? 0;
  counts.set(norm, index + 1);
  return `${rawName.replace(/\[\]$/, "")}[${index}]`;
}

/**
 * A clip's held seconds: its measured duration rounded up, or 0 when it cannot be measured, which is noted in
 * `unmeasured` with the clip's field and container so a route pricing that kind can refuse it.
 */
function heldClipSeconds(seconds: number | null, kind: UnmeasuredInputClip["kind"], container: string, clip: string, unmeasured: UnmeasuredInputClip[]): number {
  const held = ceilMeasuredSeconds(seconds);
  if (held === 0) unmeasured.push({ kind, param: clip, container });
  return held;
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

function decodeReferenceBase64(text: string, maxBytes: number, param: string): Uint8Array {
  let encoded = text;
  if (text.startsWith("data:")) {
    const uri = text.slice(5);
    const comma = uri.indexOf(",");
    if (comma < 0 || !uri.slice(0, comma).endsWith(";base64")) throw invalid("invalid_input_reference").withParam(param);
    encoded = uri.slice(comma + 1);
  } else if (isForbiddenExternalUri(text)) {
    throw invalid("unsupported_input_reference").withParam(param);
  }
  if (new TextEncoder().encode(encoded).length > Math.ceil(maxBytes / 3) * 4) throw invalid("input_reference_too_large").withParam(param);
  const bytes = base64Decode(encoded);
  if (bytes === undefined) throw invalid("invalid_input_reference").withParam(param);
  if (bytes.length > maxBytes) throw invalid("input_reference_too_large").withParam(param);
  return bytes;
}

function referenceVideoFromText(text: string, param: string, unmeasured: UnmeasuredInputClip[], clip = param): number {
  const bytes = decodeReferenceBase64(text, MAX_REFERENCE_VIDEO_BYTES, param);
  const sniffed = sniffVideo(bytes);
  if (sniffed === undefined) {
    throw invalid("unsupported_input_reference").withParam(param).withMessage("Reference video must be an MP4, QuickTime MOV, or WebM file.");
  }
  return heldClipSeconds(measureInputVideoDurationSeconds(bytes), "video", sniffed[1], clip, unmeasured);
}

function referenceVideoHead(part: FormPart, param: string, unmeasured: UnmeasuredInputClip[], clip: string): number {
  if (partSize(part) > MAX_REFERENCE_VIDEO_BYTES) throw invalid("input_reference_too_large").withParam(param);
  const bytes = part.fullData ?? part.data;
  const sniffed = sniffVideo(bytes);
  if (sniffed === undefined) {
    throw invalid("unsupported_input_reference").withParam(param).withMessage("Reference video must be an MP4, QuickTime MOV, or WebM file.");
  }
  return heldClipSeconds(measureInputVideoDurationSeconds(bytes), "video", sniffed[1], clip, unmeasured);
}

function referenceAudioFromText(text: string, param: string, unmeasured: UnmeasuredInputClip[], clip = param): number {
  const bytes = decodeReferenceBase64(text, MAX_REFERENCE_AUDIO_BYTES, param);
  const sniffed = sniffAudio(bytes);
  if (sniffed === undefined) {
    throw invalid("unsupported_input_reference").withParam(param).withMessage("Reference audio must be an MP3, WAV, M4A, OGG, or FLAC file.");
  }
  return heldClipSeconds(measureAudioDurationSeconds(bytes), "audio", sniffed[1], clip, unmeasured);
}

function referenceAudioHead(part: FormPart, param: string, unmeasured: UnmeasuredInputClip[], clip: string): number {
  if (partSize(part) > MAX_REFERENCE_AUDIO_BYTES) throw invalid("input_reference_too_large").withParam(param);
  const bytes = part.fullData ?? part.data;
  const sniffed = sniffAudio(bytes);
  if (sniffed === undefined) {
    throw invalid("unsupported_input_reference").withParam(param).withMessage("Reference audio must be an MP3, WAV, M4A, OGG, or FLAC file.");
  }
  return heldClipSeconds(measureAudioDurationSeconds(bytes), "audio", sniffed[1], clip, unmeasured);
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
