import { isGeneration, type Protocol } from "@gray/protocol";
import { upstreamDialect } from "./bedrock-host.ts";

/**
 * What a route may be asked for beyond plain generation: gray_router::Capabilities, the claims an
 * endpoint states (`Capabilities::from_claims`), the part of them one mapping is probed for
 * (gray_verifier::mapping_capabilities) and what a route may serve: its claims for its API that
 * its passing probe report proved (catalog::both, inference.rs RouteCapabilities::of).
 */
export interface Capabilities {
  readonly vision: boolean;
  readonly tools: boolean;
  readonly structured_output: boolean;
  readonly reasoning: boolean;
  readonly embedding_base64: boolean;
  readonly embedding_dimensions: boolean;
  readonly timed_transcripts: boolean;
  readonly image_output: boolean;
}

export const NO_CAPABILITIES: Capabilities = {
  vision: false,
  tools: false,
  structured_output: false,
  reasoning: false,
  embedding_base64: false,
  embedding_dimensions: false,
  timed_transcripts: false,
  image_output: false,
};

const NAMES = Object.keys(NO_CAPABILITIES) as (keyof Capabilities)[];
/** The claim vocabulary's words, in its order (`capabilityWords`). */
export const CLAIM_WORDS: readonly string[] = NAMES;

/** `Capabilities::from_claims`: null for a claim the verification layers cannot prove. `streaming` and `text` are always probed and add nothing. */
export function fromClaims(claims: readonly string[]): Capabilities | null {
  const out: Record<keyof Capabilities, boolean> = { ...NO_CAPABILITIES };
  for (const claim of claims) {
    if (claim === "streaming" || claim === "text") continue;
    if (!(NAMES as string[]).includes(claim)) return null;
    out[claim as keyof Capabilities] = true;
  }
  return out;
}

/** `mapping_capabilities`: the claims a mapping of `protocol` is probed for. */
export function mappingCapabilities(protocol: Protocol, c: Capabilities): Capabilities {
  if (isGeneration(protocol)) {
    return { ...NO_CAPABILITIES, vision: c.vision, tools: c.tools, structured_output: c.structured_output, reasoning: c.reasoning, image_output: c.image_output && protocol === "gemini" };
  }
  if (protocol === "open_ai_embeddings") return { ...NO_CAPABILITIES, embedding_base64: c.embedding_base64, embedding_dimensions: c.embedding_dimensions };
  if (protocol === "open_ai_transcriptions" || protocol === "open_ai_translations") return { ...NO_CAPABILITIES, timed_transcripts: c.timed_transcripts };
  return NO_CAPABILITIES;
}

/**
 * UTC instant when Amazon Bedrock onboarding began offering `structured_output` declarably
 * (post-R20 Bedrock Converse v3 rollout, 2026-12-20T00:00:00Z).
 *
 * Pre-cutoff Bedrock `open_ai_responses` endpoints (`capabilitiesUpdatedAtMs === null` or strictly
 * before this cutoff) get a one-time grandfathering of `structured_output` so they pick it up on
 * their next verification refresh without forcing a config edit. Once an endpoint is created or its
 * capabilities are updated at or after this cutoff (`capabilitiesUpdatedAtMs >= BEDROCK_STRUCTURED_OUTPUT_DECLARABLE_AT_MS`),
 * `config.capabilities` strictly governs and clearing `structured_output` stops checks and serving.
 *
 * `reasoning` is never grandfathered: it has been declarable since R15 and always follows `config.capabilities`.
 * Omitted (`undefined`) `capabilitiesUpdatedAtMs` fails closed (not grandfathered).
 */
export const BEDROCK_STRUCTURED_OUTPUT_DECLARABLE_AT_MS = Date.UTC(2026, 11, 20, 0, 0, 0);

/**
 * Whether a mapping qualifies for one-time pre-cutoff Amazon Bedrock `structured_output` grandfathering:
 * `open_ai_responses` on a `bedrock_converse` runtime URL whose endpoint capabilities were last set before
 * `BEDROCK_STRUCTURED_OUTPUT_DECLARABLE_AT_MS` (including `null` for rows created before the column existed).
 * Returns `false` when `capabilitiesUpdatedAtMs` is `undefined` (fail closed).
 */
export function isGrandfatheredBedrockStructuredOutput(
  baseUrl: string,
  protocol: Protocol,
  capabilitiesUpdatedAtMs?: number | null,
): boolean {
  if (protocol !== "open_ai_responses" || upstreamDialect(baseUrl) !== "bedrock_converse") return false;
  if (capabilitiesUpdatedAtMs === undefined) return false;
  return capabilitiesUpdatedAtMs === null || (Number.isFinite(capabilitiesUpdatedAtMs) && capabilitiesUpdatedAtMs < BEDROCK_STRUCTURED_OUTPUT_DECLARABLE_AT_MS);
}

/**
 * The capabilities Gray probes and (once proved by a signed probe report) serves for a mapping of
 * `protocol` on `baseUrl`:
 * - Strictly `mappingCapabilities(protocol, c)` everywhere except pre-cutoff Amazon Bedrock Converse
 *   `open_ai_responses` endpoints (`isGrandfatheredBedrockStructuredOutput`), which additionally
 *   include `structured_output` until the provider updates capabilities at or after the cutoff.
 * - `reasoning` is never auto-added; it strictly follows `config.capabilities`.
 * - Strict onboarding/verify capability gating (`capability-gate.ts`) enforces only explicitly declared
 *   `config.capabilities`.
 */
export function effectiveMappingCapabilities(
  baseUrl: string,
  protocol: Protocol,
  c: Capabilities,
  capabilitiesUpdatedAtMs?: number | null,
): Capabilities {
  const base = mappingCapabilities(protocol, c);
  if (isGrandfatheredBedrockStructuredOutput(baseUrl, protocol, capabilitiesUpdatedAtMs)) {
    return { ...base, structured_output: true };
  }
  return base;
}

/** catalog::both. */
export function both(a: Capabilities, b: Capabilities): Capabilities {
  const out: Record<keyof Capabilities, boolean> = { ...NO_CAPABILITIES };
  for (const n of NAMES) out[n] = a[n] && b[n];
  return out;
}

/** gray_verifier::Capabilities as a signed probe report stores it (`#[serde(default)]`: a missing field is false). */
export function parseCapabilities(v: unknown): Capabilities | null {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const out: Record<keyof Capabilities, boolean> = { ...NO_CAPABILITIES };
  for (const n of NAMES) {
    const x = o[n];
    if (x === undefined) continue;
    if (typeof x !== "boolean") return null;
    out[n] = x;
  }
  return out;
}

/** `catalog::capability_words`: the words of `c`, in the order of the claim vocabulary. */
export function capabilityWords(c: Capabilities): string[] {
  return NAMES.filter((name) => c[name]);
}
