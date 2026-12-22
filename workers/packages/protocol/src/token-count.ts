/**
 * Conservative lower-bound token counting and hold-bound clamping for server-side partial stream
 * billing on early client disconnect (CASE-05).
 *
 * Gray's `count_tokens` endpoints proxy to upstream HTTP APIs (Anthropic `/v1/messages/count_tokens`
 * and Gemini `:countTokens`) rather than embedding model-specific BPE vocabulary tables in Cloudflare
 * Workers isolates (~2.5 MiB compressed / ~30 MiB decoded heap per vocabulary across OpenAI, Claude,
 * Gemini, DeepSeek, and Qwen). On early disconnect past the drain window, when an active direct
 * upstream has not yet emitted final usage:
 *
 * - Upstream-reported counters are preferred where the protocol defines them (Anthropic
 *   `message_start` input/cache + split; Gemini `usageMetadata` cumulative mid-stream counters).
 *   Protocols without defined cumulative mid-stream output counters (Anthropic, OpenAI Chat,
 *   OpenAI Responses) ignore non-standard mid-stream output counters and count produced output via
 *   `floor(utf8Bytes / 7)`. Any accepted mid-stream upstream output counter is capped at
 *   `min(upstreamOutput, outputUtf8Bytes)` (1 token per observed UTF-8 output byte) and validated
 *   against the request's `outputLimit`.
 * - Unreported output tokens are counted strictly from parsed output deltas received from the
 *   upstream (`text_delta`, `reasoning_delta`, `tool_call_delta`, and non-streamed `tool_call_complete`,
 *   never SSE framing, keep-alives, or elapsed time) via `floor(utf8Bytes / 7)`.
 * - Unreported input tokens (OpenAI Chat / Responses without upfront usage) are counted from visible
 *   request content in `CanonicalRequest` (`messages`, `tools`, `response_format`) via
 *   `floor(utf8Bytes / 7)` (zero synthetic per-message framing overhead) plus documented inline image
 *   dimension formulas (`images.ts`), and billed at the route's cache-read rate (falling back to base
 *   input only when no cheaper cache-read rate exists). Estimated input never triggers the
 *   long-context pricing tier.
 * - Requests referencing hidden server-side state (`previous_response_id`, `conversation`, `prompt`,
 *   `item_reference`, or `cachedContent`) carry no prior conversation bytes in `CanonicalRequest`.
 *   A `previous_response_id` continuation adds the floor its parent's binding stored (A-28,
 *   `responsesCarriedInputTokens` + `responsesOutputTextBytes`); the others bill 0 for hidden context.
 * - Request bodies larger than 4 MiB (Tier B/C, `parsed.whole === false`) count the conversation text their
 *   layout scan read (`ConversationTextScan`, A-28) by the same `floor(utf8Bytes / 7)`, plus what their parsed
 *   members (tools, response format) count here; their inline images count 0.
 *
 * Empirical bound (`scripts/measure-partial-token-divisor.mjs`, `docs/research/partial-token-divisor.md`,
 * frozen corpus `docs/research/partial-token-corpus.json` `sha256=531b4bc89fcc`, `gpt-tokenizer@4.1.2`):
 * across 912 frozen samples spanning English prose, source code, CJK text (Chinese, Japanese, Korean),
 * and JSON tool arguments under OpenAI's `cl100k_base`, `o200k_base`, and `o200k_harmony` encodings,
 * worst-case UTF-8 bytes/token is 6.450 (`o200k_base` English prose) and 6.293 (`cl100k_base`).
 * Dividing by 7 with floor rounding (`floor(utf8Bytes / 7)`) yields 0/912 overcounts across those
 * three encodings (max `est / real` = 0.9000 on `o200k_base`, 0.8780 on `cl100k_base`). This is an
 * empirical bound on OpenAI encodings rather than a mathematical lower bound over arbitrary strings:
 * known counterexamples with multi-byte BPE runs (deeply indented JSON at 11.476 B/tok, long runs
 * of `=` or spaces at 53-80 B/tok) compress past 7 bytes/token. Every partial settlement is bounded
 * by the request's authorized hold (`clampTokensToBound`).
 */
import { type Json, type JsonObject, isArray, isObject, toJsonString } from "@gray/json";
import { type CostRates, type UsageCounters, ZERO_COUNTERS, usageCost } from "./counters.ts";
import { dataUrlPayload, dimensions, familyTokens, imageFamily } from "./images.ts";
import type { CanonicalRequest } from "./request.ts";
import { utf8Length } from "./text.ts";
import type { Protocol } from "./types.ts";
import type { BilledTokens } from "./usage.ts";

/**
 * Empirical UTF-8 bytes-per-token divisor for unreported partial-stream token counts.
 * Measured across 912 frozen samples (English prose, code, CJK, JSON tool args) on OpenAI's
 * `cl100k_base`, `o200k_base`, and `o200k_harmony` (`gpt-tokenizer@4.1.2`): `floor(utf8Bytes / 7)`
 * produces 0/912 overcounts; known counterexamples include deeply indented JSON and long runs of
 * repeated characters or spaces (`docs/research/partial-token-divisor.md`).
 */
export const UTF8_BYTES_PER_TOKEN = 7n;

/**
 * Calibrated UTF-8 bytes-per-token divisor for expected input token estimation used in routing quote
 * selection (never for early-disconnect billing or credit-hold bounds). Across the 912 frozen samples
 * in `docs/research/partial-token-divisor.md`, `floor(utf8Bytes / 4)` yields aggregate `est / real`
 * of 0.9194 on `o200k_base` / `o200k_harmony` and 0.8256 on `cl100k_base`.
 */
export const ESTIMATED_UTF8_BYTES_PER_TOKEN = 4n;

const U64_MAX = 0xffff_ffff_ffff_ffffn;
const CLAMP_SCALE = 1_000_000n;

/**
 * Converts a UTF-8 byte count of parsed semantic content to a conservative token count via
 * `floor(bytes / 7)` (empirical bound on OpenAI encodings; see `partial-token-divisor.md`).
 */
export function tokensFromUtf8Bytes(bytes: bigint): bigint {
  if (bytes <= 0n) return 0n;
  return bytes / UTF8_BYTES_PER_TOKEN;
}

/**
 * Converts a UTF-8 byte count of parsed semantic content to an expected token estimate via
 * `floor(bytes / 4)`, clamped to u64, for routing quote selection (`partial-token-divisor.md`).
 */
export function estimatedTokensFromUtf8Bytes(bytes: bigint): bigint {
  if (bytes <= 0n) return 0n;
  const tokens = bytes / ESTIMATED_UTF8_BYTES_PER_TOKEN;
  return tokens > U64_MAX ? U64_MAX : tokens;
}

/** True when a string carries an inline base64 data URI that must not be counted as text bytes. */
function isInlineBase64DataUrl(value: string): boolean {
  return value.startsWith("data:") && value.includes(";base64,");
}

/**
 * Counts UTF-8 bytes of semantic text inside an arbitrary JSON value while skipping inline base64
 * binary blobs (images, audio, PDFs, `inlineData.data`, `data:...;base64,...`) so media payloads
 * never inflate text token counts.
 */
function countJsonSemanticBytes(value: Json): bigint {
  if (value === null || value === undefined) return 0n;
  if (typeof value === "string") {
    return isInlineBase64DataUrl(value) ? 0n : BigInt(utf8Length(value));
  }
  if (typeof value === "number" || typeof value === "boolean" || typeof value === "bigint") {
    return BigInt(String(value).length);
  }
  if (isArray(value)) {
    let total = 0n;
    for (const item of value) total += countJsonSemanticBytes(item);
    return total;
  }
  if (isObject(value)) {
    // Skip inline binary container objects (e.g., Anthropic source.base64, Gemini inlineData).
    const typ = value.type;
    if (typ === "base64" || typ === "image" || typ === "document") {
      let total = 0n;
      for (const [k, v] of Object.entries(value)) {
        if (k === "data" || k === "source" || k === "encrypted_content" || k === "file_data") continue;
        total += countJsonSemanticBytes(v as Json);
      }
      return total;
    }
    let total = 0n;
    for (const [k, v] of Object.entries(value)) {
      if (k === "inlineData" || k === "inline_data" || k === "encrypted_content" || k === "file_data") continue;
      if (k === "data" && typeof v === "string" && v.length > 128) continue;
      total += BigInt(utf8Length(k)) + countJsonSemanticBytes(v as Json);
    }
    return total;
  }
  return 0n;
}

/**
 * Extracts visible semantic UTF-8 bytes and documented inline image tokens from a parsed
 * `CanonicalRequest`. Shared between conservative early-disconnect counting (`floor(textBytes / 7)`)
 * and expected routing-quote estimation (`floor(textBytes / 4)`).
 */
function canonicalRequestInputSize(canonical: CanonicalRequest): { readonly textBytes: bigint; readonly imageTokens: bigint } {
  const family = imageFamily(canonical.protocol, canonical.model);
  let textBytes = 0n;
  let imageTokens = 0n;

  for (const msg of canonical.messages) {
    if (msg.name !== null && msg.name.length > 0) {
      textBytes += BigInt(utf8Length(msg.name));
    }
    for (const block of msg.content) {
      switch (block.type) {
        case "text":
          textBytes += BigInt(utf8Length(block.text));
          break;
        case "reasoning":
          if (block.text !== null) textBytes += BigInt(utf8Length(block.text));
          break;
        case "tool_use":
          textBytes += BigInt(utf8Length(block.name)) + BigInt(utf8Length(toJsonString(block.input)));
          break;
        case "tool_result":
          textBytes += countJsonSemanticBytes(block.content);
          break;
        case "image_url": {
          if (family !== undefined) {
            const payload = dataUrlPayload(block.url);
            const size = payload === undefined ? undefined : dimensions(payload);
            if (size !== undefined) imageTokens += familyTokens(family, size);
          }
          break;
        }
        case "input_image": {
          if (family !== undefined) {
            const size = dimensions(block.data);
            if (size !== undefined) imageTokens += familyTokens(family, size);
          }
          break;
        }
        case "file":
          if (block.filename !== null) textBytes += BigInt(utf8Length(block.filename));
          break;
        case "native":
          textBytes += countJsonSemanticBytes(block.value);
          break;
      }
    }
  }

  for (const tool of canonical.tools) {
    textBytes += BigInt(utf8Length(tool.name));
    if (tool.description !== null) textBytes += BigInt(utf8Length(tool.description));
    textBytes += BigInt(utf8Length(toJsonString(tool.parameters)));
  }

  if (canonical.response_format?.type === "json_schema") {
    textBytes += BigInt(utf8Length(canonical.response_format.name));
    textBytes += BigInt(utf8Length(toJsonString(canonical.response_format.schema)));
  }

  return { textBytes, imageTokens };
}

/**
 * Counts a conservative lower bound of visible input tokens from a parsed `CanonicalRequest`
 * (`parsed.whole === true`): semantic text, reasoning text, tool calls/results, tool schemas, JSON
 * response schemas (`floor(textBytes / 7)`, zero synthetic per-message framing overhead), and
 * documented image tokens for inline images with decodable headers.
 *
 * Hidden server-side context referenced by `previous_response_id`, `conversation`, `prompt`,
 * `item_reference`, or `cachedContent` is not present in `CanonicalRequest` and contributes 0 tokens;
 * For Tier B/C bodies (`>4 MiB`, `parsed.whole === false`) the conversation reads as empty here: this counts
 * their parsed members, and the gateway adds the conversation text the layout scan counted
 * (`ConversationTextScan`, gateway `countedInputTokens`).
 */
export function countCanonicalRequestInputTokens(canonical: CanonicalRequest): bigint {
  const { textBytes, imageTokens } = canonicalRequestInputSize(canonical);
  const total = tokensFromUtf8Bytes(textBytes) + imageTokens;
  return total > U64_MAX ? U64_MAX : total;
}

/**
 * Estimates expected visible input tokens from a parsed `CanonicalRequest` for routing quote
 * selection: `floor(textBytes / 4) + imageTokens`, clamped to u64. Shares byte and image extraction
 * with `countCanonicalRequestInputTokens` (`canonicalRequestInputSize`) while using the calibrated
 * `ESTIMATED_UTF8_BYTES_PER_TOKEN` (4n) divisor instead of the conservative early-disconnect divisor (7n).
 */
export function estimateCanonicalRequestInputTokens(canonical: CanonicalRequest): bigint {
  const { textBytes, imageTokens } = canonicalRequestInputSize(canonical);
  const total = estimatedTokensFromUtf8Bytes(textBytes) + imageTokens;
  return total > U64_MAX ? U64_MAX : total;
}

/**
 * Lower bound (A-28) of the input a stored Responses reply's own request carries into a `previous_response_id`
 * continuation: the visible text of its input items, by `countCanonicalRequestInputTokens`'s rule. Left out: its
 * `instructions` (the first message when `hasInstructions`; a continuation does not carry them), its tools and
 * response format (each request sends its own), its images (`familyTokens` is an upper bound), its reasoning items
 * (a provider may drop earlier reasoning from the context) and file names.
 */
export function responsesCarriedInputTokens(canonical: CanonicalRequest, hasInstructions: boolean): bigint {
  const own = hasInstructions ? canonical.messages.slice(1) : canonical.messages;
  const messages = own.map((m) => ({
    ...m,
    content: m.content.filter((b) => b.type !== "image_url" && b.type !== "input_image" && b.type !== "reasoning" && b.type !== "file"),
  }));
  return countCanonicalRequestInputTokens({ ...canonical, messages, tools: [], response_format: null });
}

/**
 * UTF-8 bytes of the text a Responses reply's `output` carries into a continuation (A-28): `message` items'
 * `output_text` text and `refusal`, and `function_call` arguments. Reasoning, media and unknown items count 0.
 */
export function responsesOutputTextBytes(output: readonly Json[] | undefined): bigint {
  if (output === undefined) return 0n;
  let bytes = 0n;
  for (const item of output) {
    if (!isObject(item)) continue;
    const typ = item.type;
    if (typ === "function_call") {
      if (typeof item.arguments === "string") bytes += BigInt(utf8Length(item.arguments));
      continue;
    }
    if (typ !== "message" || !isArray(item.content)) continue;
    for (const part of item.content) {
      if (!isObject(part)) continue;
      if (part.type === "output_text" && typeof part.text === "string") bytes += BigInt(utf8Length(part.text));
      else if (part.type === "refusal" && typeof part.refusal === "string") bytes += BigInt(utf8Length(part.refusal));
    }
  }
  return bytes;
}

/**
 * Builds a minimal protocol-native `rawUsage` object whose `@gray/protocol` `billedTokens` and
 * `@gray/ledger-keys` `generationTokenCounters` reproduce `tokens` exactly. Returns `null` for
 * non-generation protocols or internally inconsistent cache subsets.
 *
 * Modality note (N2): partial disconnect usage omits image/audio modality breakdown arrays (such as
 * Gemini `candidatesTokensDetails`) when not reported mid-stream, billing produced tokens at text
 * rates (which is conservative because text rates are at or below image/audio output rates).
 */
export function buildNativeUsageObject(protocol: Protocol, tokens: BilledTokens<bigint>): JsonObject | null {
  if (
    tokens.input < 0n ||
    tokens.output < 0n ||
    tokens.cache_read < 0n ||
    tokens.cache_write < 0n ||
    tokens.cache_write_1h < 0n ||
    tokens.cache_write_1h > tokens.cache_write ||
    tokens.cache_read + tokens.cache_write > tokens.input
  ) {
    return null;
  }

  switch (protocol) {
    case "open_ai_chat": {
      const raw: JsonObject = {
        prompt_tokens: tokens.input,
        completion_tokens: tokens.output,
      };
      if (tokens.cache_read > 0n || tokens.cache_write > 0n) {
        const details: JsonObject = {};
        if (tokens.cache_read > 0n) details.cached_tokens = tokens.cache_read;
        if (tokens.cache_write > 0n) details.cache_write_tokens = tokens.cache_write;
        raw.prompt_tokens_details = details;
      }
      return raw;
    }
    case "open_ai_responses": {
      const raw: JsonObject = {
        input_tokens: tokens.input,
        output_tokens: tokens.output,
      };
      if (tokens.cache_read > 0n || tokens.cache_write > 0n) {
        const details: JsonObject = {};
        if (tokens.cache_read > 0n) details.cached_tokens = tokens.cache_read;
        if (tokens.cache_write > 0n) details.cache_write_tokens = tokens.cache_write;
        raw.input_tokens_details = details;
      }
      return raw;
    }
    case "anthropic_messages": {
      const uncached = tokens.input - tokens.cache_read - tokens.cache_write;
      const raw: JsonObject = {
        input_tokens: uncached,
        output_tokens: tokens.output,
      };
      if (tokens.cache_read > 0n) raw.cache_read_input_tokens = tokens.cache_read;
      if (tokens.cache_write > 0n) {
        raw.cache_creation_input_tokens = tokens.cache_write;
        if (tokens.cache_write_1h > 0n) {
          raw.cache_creation = {
            ephemeral_5m_input_tokens: tokens.cache_write - tokens.cache_write_1h,
            ephemeral_1h_input_tokens: tokens.cache_write_1h,
          };
        }
      }
      return raw;
    }
    case "gemini": {
      if (tokens.cache_write > 0n || tokens.cache_write_1h > 0n) return null;
      const raw: JsonObject = {
        promptTokenCount: tokens.input,
        candidatesTokenCount: tokens.output,
      };
      if (tokens.cache_read > 0n) raw.cachedContentTokenCount = tokens.cache_read;
      return raw;
    }
    default:
      return null;
  }
}

function tokensToCounters(tokens: BilledTokens<bigint>): UsageCounters {
  return {
    ...ZERO_COUNTERS,
    input_tokens: tokens.input,
    output_tokens: tokens.output,
    cache_read_input_tokens: tokens.cache_read,
    cache_write_input_tokens: tokens.cache_write,
    cache_write_1h_input_tokens: tokens.cache_write_1h,
  };
}

/**
 * Safely clamps partial produced token counters so `usageCost(clamped, rates) <= boundM` while
 * preserving cache subset invariants (`cache_read + cache_write <= input`, `cache_write_1h <= cache_write`).
 * Reduces output tokens first, then scales input/cache counters proportionally if input alone exceeds `boundM`.
 */
export function clampTokensToBound(tokens: BilledTokens<bigint>, rates: CostRates, boundM: bigint): BilledTokens<bigint> {
  if (boundM <= 0n) {
    return { input: 0n, output: 0n, cache_read: 0n, cache_write: 0n, cache_write_1h: 0n };
  }
  const initialCost = usageCost(tokensToCounters(tokens), rates);
  if (initialCost !== undefined && initialCost <= boundM) return tokens;

  // Step 1: check if clamping output alone fits within `boundM`.
  const inputOnly: BilledTokens<bigint> = { ...tokens, output: 0n };
  const inputOnlyCost = usageCost(tokensToCounters(inputOnly), rates);
  if (inputOnlyCost !== undefined && inputOnlyCost <= boundM) {
    let lo = 0n;
    let hi = tokens.output;
    while (lo < hi) {
      const mid = (lo + hi + 1n) / 2n;
      const c = usageCost(tokensToCounters({ ...tokens, output: mid }), rates);
      if (c !== undefined && c <= boundM) lo = mid;
      else hi = mid - 1n;
    }
    return { ...tokens, output: lo };
  }

  // Step 2: input side alone exceeds `boundM`; scale input components proportionally with output = 0.
  const uncached = tokens.input - tokens.cache_read - tokens.cache_write;
  const cacheWrite5m = tokens.cache_write - tokens.cache_write_1h;
  const scaleTokens = (num: bigint): BilledTokens<bigint> => {
    const u = (uncached * num) / CLAMP_SCALE;
    const cr = (tokens.cache_read * num) / CLAMP_SCALE;
    const cw5m = (cacheWrite5m * num) / CLAMP_SCALE;
    const cw1h = (tokens.cache_write_1h * num) / CLAMP_SCALE;
    const cw = cw5m + cw1h;
    return {
      input: u + cr + cw,
      output: 0n,
      cache_read: cr,
      cache_write: cw,
      cache_write_1h: cw1h,
    };
  };

  let lo = 0n;
  let hi = CLAMP_SCALE;
  while (lo < hi) {
    const mid = (lo + hi + 1n) / 2n;
    const c = usageCost(tokensToCounters(scaleTokens(mid)), rates);
    if (c !== undefined && c <= boundM) lo = mid;
    else hi = mid - 1n;
  }
  return scaleTokens(lo);
}
