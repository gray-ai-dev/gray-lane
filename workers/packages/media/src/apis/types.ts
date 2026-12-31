/**
 * The model APIs beyond chat generation: image generation and edits, speech, transcription and
 * translation, embeddings and video (crates/gray-gateway/src/apis/mod.rs). Each API module turns a
 * client request into an `ApiRequest` (the model, its unit-price selectors, a bound on what it can
 * consume, the body to forward) and meters its upstream answer into a `Metered` usage. The shared
 * stages (authentication, routing, the reservation, ranking, failover, settlement) are the
 * gateway's; this package only decides what is specific to each API.
 */
import type { VideoResolutionTier } from "./video-tiers.ts";
import { type UpstreamAuth, type UsageCounters } from "@gray/protocol";
import type { Json, JsonObject } from "@gray/json";

/**
 * One multipart form field. Fields without a file name are UTF-8 text. A file the gateway does not
 * hold in this object is deferred: `data` is only its first DEFERRED_HEAD_BYTES (what the decoders
 * sniff), `size` its whole length and `marker` the token the gateway replaces with the rest of it
 * when it sends a request that carries it (docs/cloudflare-native/media.md 2.1: uploads stream, no
 * upload is ever held whole).
 */
export interface FormPart {
  readonly name: string;
  readonly fileName: string | undefined;
  readonly contentType: string | undefined;
  readonly data: Uint8Array;
  /** The whole length of a deferred file; absent when `data` is the whole field. */
  readonly size?: number;
  /** A deferred file's marker: `GRAYDEFERRED` and 32 lowercase hex digits (base64's alphabet, a multiple of four characters). */
  readonly marker?: string;
  /** Optional zero-copy view over a deferred file's complete bytes for in-memory duration measurement; never serialized or forwarded. */
  readonly fullData?: Uint8Array;
}

/**
 * The bytes of a deferred file that are held (`FormPart.data`): what the decoders read of an upload
 * (images.rs sniffs the first 48 bytes, `SNIFF_BYTES`; a type signature needs 12), and a multiple of
 * three, so the base64 of the head is the start of the base64 of the whole file.
 */
export const DEFERRED_HEAD_BYTES = 48;

/** A deferred file's marker as the gateway writes it: never part of a client's base64 (the gateway draws its 128 random bits per file). */
export const DEFERRED_MARKER = /GRAYDEFERRED[0-9a-f]{32}/;

/** A field's whole length: a deferred file's `size`, else its bytes. */
export function partSize(part: FormPart): number {
  return part.size ?? part.data.length;
}

/** Whether the field's bytes are held elsewhere (`data` is only its head). */
export function isDeferred(part: FormPart): boolean {
  return part.marker !== undefined && part.size !== undefined;
}

const BASE64_CHUNK = 0x8000;

function base64Of(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += BASE64_CHUNK) binary += String.fromCharCode(...bytes.subarray(i, i + BASE64_CHUNK));
  return btoa(binary);
}

/**
 * Standard base64 of a field's whole bytes. A deferred file's is the base64 of its head followed by
 * its marker: the gateway replaces the marker with the base64 of the rest when it sends the request
 * (the head is a multiple of three bytes, so the two encodings join into the whole file's).
 */
export function partBase64(part: FormPart): string {
  if (!isDeferred(part)) return base64Of(part.data);
  return `${base64Of(part.data.subarray(0, DEFERRED_HEAD_BYTES))}${part.marker}`;
}

const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** `FormPart::text`: the text of a field without a file name; undefined for a file or invalid UTF-8. */
export function partText(part: FormPart): string | undefined {
  if (part.fileName !== undefined) return undefined;
  try {
    return strictUtf8.decode(part.data);
  } catch {
    return undefined;
  }
}

/** A client body as received: one JSON value, or a multipart form's fields in order. */
export type Received = { readonly kind: "json"; readonly value: Json } | { readonly kind: "form"; readonly parts: readonly FormPart[] };

/** The request body as forwarded, before the upstream model is set: a JSON object, or a form's fields in order. */
export type ApiBody = { readonly kind: "json"; readonly value: JsonObject } | { readonly kind: "multipart"; readonly parts: readonly FormPart[] };

/**
 * Upper bounds on what a request can consume; `undefined` means the request does not bound that
 * component (the reservation is then the whole per-request ceiling, unless every eligible route
 * prices that component at zero).
 */
export interface Bound {
  readonly inputTokens: bigint | undefined;
  readonly outputTokens: bigint | undefined;
  /** Billing units of the protocol (`billingUnit`). */
  readonly units: bigint | undefined;
}

export const UNBOUNDED: Bound = { inputTokens: undefined, outputTokens: undefined, units: undefined };

/** Canonical input modality derived from a video request's attached reference media (Video Protocol v2.5). */
export type VideoInputModality = "t2v" | "i2v" | "ref2v" | "v2v";

/** Canonical short-edge resolution tier for video pricing (Video Protocol v2.5). */
export type { VideoResolutionTier };

/** Decoded reference media counts and measured durations (ceiling seconds) used to compute composite input-media holds and billing. */
/**
 * A reference clip whose playable duration could not be measured: its kind, the field it came in (an array field with
 * its index, e.g. `reference_videos[1]`), and its container as sniffed (`mp4`, `mov`, `webm`, `mp3`, `wav`, `m4a`,
 * `ogg`, `flac`). A route that prices that kind's input seconds refuses the request (gateway apis/intake.ts); one that
 * does not serves it.
 */
export interface UnmeasuredInputClip {
  readonly kind: "video" | "audio";
  readonly param: string;
  readonly container: string;
}

export interface VideoInputMediaBounds {
  readonly inputImages: number;
  readonly inputVideos: number;
  readonly inputAudio: number;
  /** Sum of `ceil(measuredSeconds)` across attached reference videos (0 for unmeasurable clips). */
  readonly inputVideoSeconds: number;
  /** Sum of `ceil(measuredSeconds)` across attached reference audio clips (0 for unmeasurable clips). */
  readonly inputAudioSeconds: number;
  /** The clips counted above as 0 s because they could not be measured, in request order; absent when there are none. */
  readonly unmeasured?: readonly UnmeasuredInputClip[];
}

/** Structured pricing and hold metadata derived from a decoded `open_ai_videos` entry request. */
export interface VideoPricingContext {
  readonly size: string | null;
  readonly explicitResolution: string | null;
  readonly inferredResolution: VideoResolutionTier | null;
  readonly tier: string | null;
  readonly tierField: string | null;
  readonly strictTier: boolean;
  readonly audio: boolean | null;
  readonly audioField: string | null;
  readonly modality: VideoInputModality;
  readonly secondsRequested: bigint | null;
  readonly inputMedia: VideoInputMediaBounds;
}

/** A decoded API request. */
export interface ApiRequest {
  /**
   * The deferred files whose markers the body carries (a video's `input_reference` sent as a form
   * file is in its JSON body as a `data:` URI ending in the file's marker): what sends the request
   * finds each marker's file by.
   */
  readonly deferred?: readonly FormPart[];
  /** The requested (customer-facing) model. */
  readonly model: string;
  /** The upstream answers as a stream rather than one body. */
  readonly stream: boolean;
  /** Unit-price selectors, most specific first, e.g. `["1024x1024:high", "1024x1024"]`; the offer's `*` price applies when none matches unless `strictSelectors` is true. */
  readonly selectors: readonly string[];
  /**
   * When true, a route must explicitly price one of `selectors` in `unit_prices` and must not fall back to `*`
   * (used by video requests with elevated pricing modifiers such as `audio`, non-default `mode`/`quality`, or `resolution`).
   */
  readonly strictSelectors?: boolean;
  /** Human-readable detail of the strict pricing modifiers requested, for `400 unsupported_parameter` refusals. */
  readonly strictSelectorDetail?: { readonly param: string; readonly summary: string };
  /** Structured pricing and input-media bounds for `open_ai_videos` entry requests (Video Protocol v2.5). */
  readonly videoPricing?: VideoPricingContext;
  /** Number of input image files (`image` / `image[]`, excluding `mask`) decoded on `open_ai_image_edits`. */
  readonly inputImages?: number;
  readonly bound: Bound;
  readonly body: ApiBody;
}

/** What an answer consumed, ready for settlement. */
export interface Metered {
  readonly counters: UsageCounters;
  /** Native usage object, or `{unit: count}` for units Gray counts itself; always a JSON object so ledger evidence projection never drops it to `{}`. */
  readonly raw: JsonObject;
  /** The billing unit `counters.units` counts; undefined for token usage. */
  readonly unit: "images" | "seconds" | "characters" | "requests" | undefined;
}

/**
 * A route as the media APIs read it: the endpoint, its model mapping, the credential, and the price
 * the gateway found for this request's selectors. The gateway builds these from its route snapshot.
 */
export interface MediaRoute {
  readonly endpointId: string;
  readonly providerWorkspace: string;
  /** The endpoint's base URL. */
  readonly baseUrl: string;
  /** The protocol's upstream URL on an OpenAI-compatible route (`{base}/images/generations`, ...). */
  readonly url: string;
  readonly auth: UpstreamAuth;
  readonly credential: string;
  /** The capabilities the endpoint states (`streaming`, `timed_transcripts`, `embedding_base64`, ...). */
  readonly capabilities: readonly string[];
  readonly upstreamModel: string;
  /**
   * Whether the price this route has for the request (`priced_rate`) sets a unit price; undefined
   * when the route is unpriced (pricing then refuses it).
   */
  readonly billsUnits: boolean | undefined;
  /**
   * The capabilities the route's probe report proved of the endpoint's claims for its API, as claim
   * words (`catalog::capability_words` of the route's capabilities: `embedding_base64`,
   * `timed_transcripts`, ...). A request in an option shape goes to a route that proved it, never to one
   * whose check withdrew it (`preferProvingAll`).
   */
  readonly proved: readonly string[];
}

/** The clock the APIs read, in milliseconds. */
export interface Clock {
  nowMs(): number;
}

export const SYSTEM_CLOCK: Clock = { nowMs: () => Date.now() };
