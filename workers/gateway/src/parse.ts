import { MAX_ITEM_REFERENCES, MAX_REFERENCE_BYTES } from "@gray/continuation";
import { ApiError } from "@gray/errors";
import { BodyScanTrapError, type FusedBodyScan, isObject, type Json, type JsonObject, JsonError, SERDE_MAX_DEPTH, readSerdeBytes } from "@gray/json";
import {
  ConversationTextScan,
  type BodyLayout,
  type CanonicalRequest,
  type ClientBody,
  type LayoutListener,
  MEMBER_HELD_BYTES,
  type MemberSpan,
  type Protocol,
  ProtocolError,
  ScrubScan,
  ScrubSpansTooMany,
  type ScrubSpan,
  TooManyMembers,
  carriedState,
  carrierOrigin,
  conversationFields,
  exactStrings,
  layoutFromPreScan,
  locateMembers,
  memberHeldBytes,
  parseClientBody,
  parseRequest,
  refuseByteOrderMark,
  takeModels,
} from "@gray/protocol";
import { Tokenizer, TokenType } from "@streamparser/json";
import type { Body } from "./body.ts";
import { formatMiB } from "./lane/peer-model.ts";
import { PlainCursor, SpoolBroken } from "./spool.ts";

/**
 * A request body as the gateway reads it, by tier (body.ts). Every tier reads JSON as the Rust
 * gateway does (`from_slice_metered`): the last of several equal keys wins.
 *
 * - A: the whole body (`parseClientBody`). A body whose keys collapsed is sent as serde_json writes
 *   its value, never as the client's bytes (`serializeOverlaid`), so the upstream reads what Gray read.
 * - B and C: the top-level layout, and the top-level members other than the conversation parsed from
 *   their spans. A top-level key given twice keeps its last member; a member whose own keys collapsed
 *   is resent as serde_json writes it (`collapsed`). The conversation is forwarded unread: the hold
 *   bounds its input by the context window, and a route must be able to take media, since the
 *   gateway cannot tell there is none.
 */
export interface ParsedRequest {
  readonly tier: Body["tier"];
  /** Tier A: the whole body. B and C: the members other than the conversation (which reads as empty). */
  readonly value: Json;
  readonly canonical: CanonicalRequest;
  /**
   * Where each top-level member sits in the client's bytes, one member per key; null for a tier A
   * body whose keys collapsed (it is re-serialised, not spliced).
   */
  readonly layout: BodyLayout | null;
  /** Tier A and B: the bytes and the parse `serializeOverlaid` sends. */
  readonly body: ClientBody | null;
  /** Tier B and C: members whose nested keys collapsed, by key, to send as serde_json writes them. */
  readonly collapsed: ReadonlyMap<string, Json>;
  /** The conversation was read (tier A): its media and its input bound are known. */
  readonly whole: boolean;
  /**
   * Tier B and C: the UTF-8 bytes of the conversation's text, counted while the layout scan read it
   * (`ConversationTextScan`, A-28), from which an early disconnect bills its input floor. Absent on tier A, whose
   * conversation is parsed (`countCanonicalRequestInputTokens` counts it), and where nothing counted it.
   */
  readonly conversationTextBytes?: bigint;
  /**
   * Tier B and C: the conversation members cut down to the elements that may state a cache breakpoint
   * (`BreakpointScan`), by key: an array of those elements in their order, or the member's whole value when it
   * is an object. What the request can be billed at reads them as it reads a whole body (inference.ts
   * `billed`). Null where they were more than the scan holds, or one did not read: then every cache-write
   * rate may apply. Tier A: empty, the whole value holds them.
   */
  readonly breakpoints: JsonObject | null;
  /**
   * The models the customer accepts, in its order, the requested one first (`models`, @gray/protocol
   * `takeModels`, main #29); empty for a request that listed none, which asks for its `model` alone.
   */
  readonly models: readonly string[];
  /** The body named `models`: the field is left out of every upstream body (first-party APIs refuse unknown fields). */
  readonly strip: boolean;
  /**
   * Tier B and C of a Responses body: the byte spans of its `input` items only a translation reads (`ScrubScan`, the
   * server's `scrub_native` of any size), which a native request does not send. Tier A: empty, the whole value is
   * scrubbed (inference.ts `scrubbed`).
   */
  readonly scrubbed: readonly ScrubSpan[];
  /**
   * Tier B and C of a Responses body: the distinct `input[].id` values of `type === "item_reference"` items,
   * in body order (up to `MAX_ITEM_REFERENCES`, each `<= MAX_REFERENCE_BYTES`), or `null` when an invalid
   * `item_reference` (missing/non-string/empty/overlong `id`, or more than `MAX_ITEM_REFERENCES` distinct IDs)
   * was encountered so continuation pinning surfaces the same 400 `invalid_continuation_reference` refusal as
   * Tier A. Tier A and non-Responses: empty array (Tier A reads `parsed.value` directly).
   */
  readonly itemReferences: readonly string[] | null;
  /**
   * Whether the request body carries opaque provider-bound state that must not fail over across
   * operators after an attempt dials upstream: Responses `encrypted_content` (non-empty string) or
   * Anthropic `thinking.signature` / `redacted_thinking.data` (non-empty string). Detected in both
   * Tier A (whole parse) and Tier B/C (streaming token scan without holding the conversation).
   */
  readonly opaqueProviderState: boolean;
  /**
   * Whether some of that state is an OpenAI Responses API's (`encrypted_content`, its own or carried): OpenAI ties it to the
   * organization that issued it and refuses it from any other, where Anthropic drops another account's thinking and answers.
   */
  readonly accountBoundState: boolean;
  /**
   * Whether any object in the JSON body (top-level or nested) repeated a member name. Always set on
   * Tier A (from `parseClientBody`) and on Tier B when `detectDuplicates` is enabled on `parseHeld`
   * (via streaming `DuplicateKeyScan`, with zero conversation AST allocation).
   */
  readonly duplicateKeys?: boolean;
}

const UTF8_ENCODER = new TextEncoder();

/**
 * Tier B bounded layout scan bounds: every short key, enum, or ID read by Tier B listeners fits
 * within 512 UTF-8 bytes (the longest is `MAX_REFERENCE_BYTES` = 256 bytes; `mintedReasoningId`
 * caps minted reasoning IDs at 48 ASCII bytes, 1..24-char seed + 1..20-digit index). Strings past
 * 512 UTF-8 bytes spill to 260 UTF-16 code units (>= 259 even if trimmed by 1 at a surrogate pair,
 * or all code units if < 260 which still exceeds 512 UTF-8 bytes), keeping `ItemReferenceScan`,
 * `BreakpointScan`, `OpaqueStateScan`, and `ScrubScan` decisions identical without decoding
 * multi-MiB prompts, IDs, or base64 images onto the V8 heap.
 */
const TIER_B_VALUE_STRING_LIMIT_BYTES = 512;
const TIER_B_STRING_PREFIX_UNITS = MAX_REFERENCE_BYTES + 4;

/**
 * Returns the body view read by continuation pinning and reference extraction (`continuationReferences`,
 * `continuesEarlierResponse`, `pinContinuation`, `lanePin`): Tier A and non-Responses return `parsed.value`
 * directly; Tier B/C Responses requests graft the streamed `itemReferences` back into `input` (or a
 * sentinel invalid `item_reference` when `parsed.itemReferences === null`) so pinning and validation
 * behave identically across all body tiers.
 */
export function continuationBody(protocol: Protocol, parsed: ParsedRequest): Json {
  if (parsed.whole || protocol !== "open_ai_responses" || !isObject(parsed.value)) return parsed.value;
  if (parsed.itemReferences === null) {
    return { ...parsed.value, input: [{ type: "item_reference", id: "" }] };
  }
  if (parsed.itemReferences.length === 0) return parsed.value;
  return { ...parsed.value, input: parsed.itemReferences.map((id) => ({ type: "item_reference", id })) };
}

/** Whether an opaque field's value is one `holds` asks about. */
type OpaqueValue = (text: string) => boolean;

/**
 * State an upstream issued and only it may read back: a provider's own value, or a carrier of one (@gray/protocol
 * `carriedState`). An empty carrier is neither: Gray wrote it for reasoning its upstream signed nothing of. A value a
 * bounded scan cut short does not decode, and is longer than any empty carrier.
 */
const providerState: OpaqueValue = (text) => text.length > 0 && carriedState(text) !== "empty";

/** What reads a request's opaque state: any account of its issuer's API, or the issuing account alone (`ParsedRequest.accountBoundState`). */
type StateBinding = "provider" | "account";

/** The binding of an opaque field's value in a request of `protocol`; null when it holds no state (`providerState`). */
function bindingOf(protocol: Protocol, text: string): StateBinding | null {
  if (!providerState(text)) return null;
  return (carrierOrigin(text) ?? protocol) === "open_ai_responses" ? "account" : "provider";
}

/** The stricter of two bindings. */
function stricter(a: StateBinding | null, b: StateBinding | null): StateBinding | null {
  return a === "account" || b === "account" ? "account" : (a ?? b);
}

/** A provider's own value, as its own API gave it: a native route may read it, a translation may not. */
const nativeState: OpaqueValue = (text) => text.length > 0 && carriedState(text) === null;

/** What an earlier translated turn left: a translation may read it, a native route may not. */
const translatedState: OpaqueValue = (text) => carriedState(text) !== null;

/** Whether `node` or any nested object inside it has a string `encrypted_content` that `holds`. */
function hasEncryptedContent(node: Json, holds: OpaqueValue): boolean {
  if (Array.isArray(node)) {
    for (const item of node) if (hasEncryptedContent(item, holds)) return true;
    return false;
  }
  if (!isObject(node)) return false;
  if (typeof node.encrypted_content === "string" && holds(node.encrypted_content)) return true;
  for (const child of Object.values(node)) {
    if (hasEncryptedContent(child, holds)) return true;
  }
  return false;
}

function hasOpaque(protocol: Protocol, value: Json, holds: OpaqueValue): boolean {
  if (protocol === "open_ai_responses") return hasEncryptedContent(value, holds);
  if (protocol === "anthropic_messages") {
    if (!isObject(value) || !Array.isArray(value.messages)) return false;
    for (const message of value.messages) {
      if (!isObject(message) || !Array.isArray(message.content)) continue;
      for (const block of message.content) {
        if (!isObject(block)) continue;
        if (block.type === "thinking" && typeof block.signature === "string" && holds(block.signature)) return true;
        if (block.type === "redacted_thinking" && typeof block.data === "string" && holds(block.data)) return true;
      }
    }
    return false;
  }
  return false;
}

/**
 * Whether a parsed Tier A request body carries opaque provider-bound state (`providerState`):
 * - `open_ai_responses`: any top-level or nested string `encrypted_content`;
 * - `anthropic_messages`: any `messages[].content[]` block with `type === "thinking"` and a string `signature`, or
 *   `type === "redacted_thinking"` and a string `data`.
 */
export function hasOpaqueProviderState(protocol: Protocol, value: Json): boolean {
  return hasOpaque(protocol, value, providerState);
}

/** How a request's provider-bound state keeps it at the operator it dials (`DispatchPlan.lockOperatorOnDial`); null when it carries none. */
export function operatorLockOf(parsed: Pick<ParsedRequest, "accountBoundState" | "opaqueProviderState">): "always" | "unless_no_work" | null {
  if (parsed.accountBoundState) return "always";
  return parsed.opaqueProviderState ? "unless_no_work" : null;
}

/** Whether some of that state is bound to the account that issued it (`ParsedRequest.accountBoundState`). */
export function hasAccountBoundState(protocol: Protocol, value: Json): boolean {
  return hasOpaque(protocol, value, (text) => bindingOf(protocol, text) === "account");
}

/**
 * Whether that state is a provider's own rather than what an earlier translated turn left (`nativeState`): the request
 * then stays on its native routes. A carrier sends it the other way: only a translation reads one.
 */
export function hasNativeProviderState(protocol: Protocol, value: Json): boolean {
  return hasOpaque(protocol, value, nativeState);
}

/** Whether the request returns what an earlier translated turn left (`translatedState`). */
export function hasTranslatedState(protocol: Protocol, value: Json): boolean {
  return hasOpaque(protocol, value, translatedState);
}

/**
 * What the request path takes out of the read body before anything else reads it, in the server's order
 * (inference.rs `forward_traced`): the customer's routing preference (`Preference::take`, which removes the
 * `provider` member), before the fallback models and the protocol's own parse. Its refusal refuses the body.
 */
export type TakeFromBody = (value: Json) => ApiError | null;

/**
 * Takes the customer's fallback models out of `value` before it is parsed (model_fallbacks.rs `take`):
 * a body without a `model` asks for the first listed one. 400 `invalid_models` for a list that is not an
 * array of 1 to 4 distinct model ids of at most 512 bytes without control characters.
 */
function withModels(protocol: Protocol, value: Json): { readonly models: readonly string[]; readonly strip: boolean } | ApiError {
  const strip = (protocol === "open_ai_chat" || protocol === "open_ai_responses" || protocol === "anthropic_messages") && value !== null && typeof value === "object" && !Array.isArray(value) && Object.hasOwn(value, "models");
  const models = takeModels(value, protocol);
  if (models === "invalid_models") return new ApiError(400, "invalid_models");
  return { models, strip };
}

export const PROTOCOL_TITLES: Partial<Record<Protocol, string>> = {
  open_ai_chat: "the OpenAI Chat Completions API (/v1/chat/completions)",
  open_ai_responses: "the OpenAI Responses API (/v1/responses)",
  anthropic_messages: "the Anthropic Messages API (/v1/messages)",
  gemini: "the Gemini API (/v1beta/models/...)",
};

/** 400 `invalid_protocol_request` naming what the parser found wrong (a field, a type, a role; never the content). */
export function invalidProtocolRequest(protocol: Protocol, error: ProtocolError): ApiError {
  const detail = error.detail.kind === "invalid_request" ? error.detail.message : error.message;
  return new ApiError(400, "invalid_protocol_request")
    .withMessage(`The request body is not a valid request for ${PROTOCOL_TITLES[protocol] ?? protocol}: ${detail}.`)
    .withHelp("docs");
}

function refusal(protocol: Protocol, error: unknown): ApiError {
  if (error instanceof ProtocolError) {
    if (error.detail.kind === "invalid_request" && error.detail.message === "invalid JSON") return new ApiError(400, "invalid_json");
    return invalidProtocolRequest(protocol, error);
  }
  return new ApiError(400, "invalid_json");
}

/**
 * The layout with one member per key, the last of each: serde_json keeps the last of several equal
 * keys, and the splice then sends only that one.
 */
function lastOfEach(layout: BodyLayout): BodyLayout {
  const last = new Map<string, number>();
  layout.members.forEach((m, i) => last.set(m.key, i));
  if (last.size === layout.members.length) return layout;
  return { open: layout.open, close: layout.close, members: layout.members.filter((m, i) => last.get(m.key) === i) };
}

/**
 * A body of tier A or B, held as bytes. A tier B body's top-level members are held as records while
 * its layout is read, at most `heldMax` bytes of them (`memberHeldBytes`; BODY_PARSE_MAX_BYTES, the most
 * of one document the gateway parses whole): a body naming more is refused with 413 (`membersTooMany`).
 */
export function parseHeld(
  protocol: Protocol,
  tier: "A" | "B",
  bytes: Uint8Array,
  modelPath: string | null,
  heldMax: number = Number.MAX_SAFE_INTEGER,
  take: TakeFromBody | null = null,
  options?: { readonly detectDuplicates?: boolean; readonly preScan?: FusedBodyScan },
): ParsedRequest | ApiError {
  if (tier === "A") {
    let body: ClientBody;
    try {
      body = parseClientBody(protocol, bytes, options?.preScan);
    } catch (error) {
      if (error instanceof BodyScanTrapError) return new ApiError(500, "internal_error");
      return refusal(protocol, error);
    }
    const taken = take?.(body.value) ?? null;
    if (taken !== null) return taken;
    const listed = withModels(protocol, body.value);
    if (listed instanceof ApiError) return listed;
    let canonical: CanonicalRequest;
    try {
      canonical = parseRequest(protocol, modelPath, body.value);
    } catch (error) {
      return refusal(protocol, error);
    }
    let layout: BodyLayout | null = null;
    if (!body.duplicateKeys) {
      try {
        layout = options?.preScan !== undefined ? layoutFromPreScan(options.preScan) : locateMembers(bytes);
      } catch (error) {
        if (error instanceof BodyScanTrapError) return new ApiError(500, "internal_error");
        return new ApiError(400, "invalid_json");
      }
    }
    return {
      tier,
      value: body.value,
      canonical,
      layout,
      body,
      collapsed: new Map(),
      whole: true,
      breakpoints: {},
      scrubbed: [],
      itemReferences: [],
      opaqueProviderState: hasOpaqueProviderState(protocol, body.value),
      accountBoundState: hasAccountBoundState(protocol, body.value),
      duplicateKeys: body.duplicateKeys,
      ...listed,
    };
  }
  const scan = BreakpointScan.of(protocol, heldMax);
  const scrub = ScrubScan.of(protocol, heldMax);
  const itemRefs = ItemReferenceScan.of(protocol);
  const opaque = OpaqueStateScan.of(protocol);
  const dupScan = options?.detectDuplicates === true ? new DuplicateKeyScan(heldMax) : null;
  const text = ConversationTextScan.of(protocol);
  // `text` reads only a string's decoded length and its first units (a `data:` URL), so every protocol's strings are bounded.
  const needsShortValues = true;
  const keepWhole =
    dupScan !== null || scrub !== null
      ? (): boolean | string => {
          if (dupScan?.expectingKey()) return true;
          if (scrub?.expectingEncryptedContent()) return "gr1.";
          return false;
        }
      : undefined;
  let rawLayout: BodyLayout;
  let layout: BodyLayout;
  let scrubbed: ScrubSpan[];
  try {
    rawLayout = locateMembers(
      bytes,
      heldMax,
      listeners(scan?.listen, scrub?.listen, itemRefs?.listen, opaque?.listen, dupScan?.listen, text.listen),
      {
        valueLimit: needsShortValues ? TIER_B_VALUE_STRING_LIMIT_BYTES : 0,
        prefixUnits: needsShortValues ? TIER_B_STRING_PREFIX_UNITS : 0,
        ...(keepWhole === undefined ? {} : { keepWhole }),
      },
    );
    layout = lastOfEach(rawLayout);
    scrubbed = scrub?.spans(layout) ?? [];
  } catch (error) {
    if (error instanceof BodyScanTrapError) return new ApiError(500, "internal_error");
    if (error instanceof TooManyMembers) return membersTooMany(error.limit);
    if (error instanceof ScrubSpansTooMany) return scrubbedTooMany(error.limit);
    return new ApiError(400, "invalid_json");
  }
  if (dupScan?.limitExceeded) return membersTooMany(heldMax);
  const breakpoints = scan === null ? {} : scan.read(layout, (span) => bytes.subarray(span.start, span.end));
  return withText(fromMembers(
    protocol,
    tier,
    layout,
    (m) => bytes.subarray(m.valueStart, m.valueEnd),
    modelPath,
    bytes,
    take,
    breakpoints,
    scrubbed,
    itemRefs === null ? [] : itemRefs.result(),
    opaque?.found ?? null,
    dupScan === null ? undefined : dupScan.found || rawLayout.members.length !== layout.members.length,
  ), text);
}

/** A tier B or C parse with the conversation text its layout scan counted (`ParsedRequest.conversationTextBytes`). */
function withText(parsed: ParsedRequest | ApiError, text: ConversationTextScan): ParsedRequest | ApiError {
  return parsed instanceof ApiError ? parsed : { ...parsed, conversationTextBytes: text.textBytes };
}

/** One listener that hands each token to every one given, in order. */
function listeners(...each: (LayoutListener | undefined)[]): LayoutListener | undefined {
  const given = each.filter((l): l is LayoutListener => l !== undefined);
  if (given.length <= 1) return given[0];
  return (token, value, offset, bytes) => {
    for (const listen of given) listen(token, value, offset, bytes);
  };
}

/** One element of a conversation member (or its whole value) that may state a cache breakpoint, by byte offsets. */
export interface ElementSpan {
  /** The member's key, and where it starts (`MemberSpan.keyStart`): of two equal keys only the last is read. */
  readonly key: string;
  readonly member: number;
  /** The member's value is an array and this is one of its elements; else it is the whole value, an object. */
  readonly element: boolean;
  readonly start: number;
  readonly end: number;
}

/**
 * The keys a cache breakpoint is read from, by protocol (`BilledInput::of`, billed.ts): Anthropic's
 * `cache_control` (`anthropic_cache_controls`), and on Chat and Responses an OpenAI-compatible relay's
 * `cache_control` and OpenAI's own `prompt_cache_breakpoint`. Gemini states none.
 */
function breakpointKeys(protocol: Protocol): readonly string[] {
  switch (protocol) {
    case "anthropic_messages":
      return ["cache_control"];
    case "open_ai_chat":
    case "open_ai_responses":
      return ["cache_control", "prompt_cache_breakpoint"];
    default:
      return [];
  }
}

/**
 * The elements of a body's conversation members (`conversationFields`) that may state a cache breakpoint, found
 * while the layout scan tokenizes a body too large to parse whole (tier B and C): each element of a member that is
 * an array, or a member's whole value when it is an object, that holds a string equal to a key a breakpoint is
 * read from (`breakpointKeys`, as the tokenizer decodes it, so an escaped key counts too). Every other element
 * holds no such key anywhere, so a rule that reads breakpoints (billed.ts `billedInputOf`) reads the same of the
 * conversation cut down to these elements as of the whole one, which the server reads (`BilledInput::of`).
 *
 * Their records and bytes are held up to `heldMax` in all (BODY_PARSE_MAX_BYTES, the most of one document the
 * gateway parses whole), past which none is kept and `read` answers null. A member scalar (a string `system`)
 * holds no breakpoint any rule reads.
 */
export class BreakpointScan {
  readonly spans: ElementSpan[] = [];
  private depth = 0;
  private expectKey = false;
  /** The top-level member being read: its key and offset, whether it is a conversation member, and its value's shape. */
  private member: { key: string; at: number; conversation: boolean; shape: "pending" | "array" | "object" | "done" } | null = null;
  /** The element (or whole object) being read: where it started, and whether it holds a breakpoint key. */
  private start = -1;
  private flagged = false;
  private held = 0;
  private overflow = false;
  private readonly fields: readonly string[];
  private readonly keys: readonly string[];
  private readonly heldMax: number;

  private constructor(fields: readonly string[], keys: readonly string[], heldMax: number) {
    this.fields = fields;
    this.keys = keys;
    this.heldMax = heldMax;
  }

  /** The scan of a `protocol` body, or null where no breakpoint is read (Gemini). */
  static of(protocol: Protocol, heldMax: number): BreakpointScan | null {
    const keys = breakpointKeys(protocol);
    return keys.length === 0 ? null : new BreakpointScan(conversationFields(protocol), keys, heldMax);
  }

  /** The layout scan's listener (`LayoutListener`): every token it reads, in order. */
  readonly listen: LayoutListener = (token, value, offset) => {
    const m = this.member;
    switch (token) {
      case TokenType.LEFT_BRACE:
      case TokenType.LEFT_BRACKET:
        if (this.depth === 0) {
          this.expectKey = true;
        } else if (this.depth === 1 && m !== null && m.conversation) {
          // A member's value opens: an array's elements are read one by one, an object whole.
          m.shape = token === TokenType.LEFT_BRACKET ? "array" : "object";
          if (m.shape === "object") this.begin(offset);
        } else if (this.depth === 2 && m !== null && m.shape === "array" && this.start < 0) {
          this.begin(offset);
        }
        this.depth += 1;
        return;
      case TokenType.RIGHT_BRACE:
      case TokenType.RIGHT_BRACKET:
        this.depth -= 1;
        if (this.depth === 1 && m !== null && m.conversation) {
          if (m.shape === "array" && this.start >= 0) this.end(offset);
          else if (m.shape === "object") this.end(offset + 1);
          m.shape = "done";
        }
        return;
      case TokenType.COMMA:
        if (this.depth === 1) {
          this.member = null;
          this.expectKey = true;
        } else if (this.depth === 2 && m !== null && m.shape === "array" && this.start >= 0) {
          this.end(offset);
        }
        return;
      case TokenType.STRING:
        if (this.depth === 1 && this.expectKey) {
          this.member = { key: value as string, at: offset, conversation: this.fields.includes(value as string), shape: "pending" };
          this.expectKey = false;
          return;
        }
        if (this.depth >= 2 && m !== null && m.conversation && m.shape !== "done") {
          if (this.depth === 2 && m.shape === "array" && this.start < 0) this.begin(offset);
          if (this.keys.includes(value as string)) this.flagged = true;
        }
        return;
      case TokenType.COLON:
        return;
      default:
        // A number, true, false or null: an element of its own at the array's level.
        if (this.depth === 2 && m !== null && m.shape === "array" && this.start < 0) this.begin(offset);
        return;
    }
  };

  private begin(offset: number): void {
    this.start = offset;
    this.flagged = false;
  }

  private end(end: number): void {
    const m = this.member;
    if (this.flagged && m !== null && !this.overflow) {
      this.held += MEMBER_HELD_BYTES + (end - this.start);
      if (this.held > this.heldMax) this.overflow = true;
      else this.spans.push({ key: m.key, member: m.at, element: m.shape === "array", start: this.start, end });
    }
    this.start = -1;
    this.flagged = false;
  }

  /** The flagged elements of the members `layout` keeps (the last of equal keys, `lastOfEach`), in body order. */
  wanted(layout: BodyLayout): ElementSpan[] {
    if (this.overflow) return [];
    const kept = new Set(layout.members.map((m) => m.keyStart));
    return this.spans.filter((span) => kept.has(span.member));
  }

  /**
   * The conversation members of `layout` cut down to their flagged elements (`wanted`), each read as serde_json
   * reads it from `bytesOf`; null past what the scan holds, or for an element that does not read (serde's own
   * limits; the server would have refused the body).
   */
  read(layout: BodyLayout, bytesOf: (span: ElementSpan) => Uint8Array): JsonObject | null {
    if (this.overflow) return null;
    const out: Record<string, Json> = {};
    for (const span of this.wanted(layout)) {
      let value: Json;
      try {
        let bytes = bytesOf(span);
        let end = bytes.length;
        while (end > 0 && isWhitespace(bytes[end - 1])) end -= 1;
        bytes = bytes.subarray(0, end);
        value = readSerdeBytes(bytes).value;
      } catch {
        return null;
      }
      if (!span.element) {
        out[span.key] = value;
        continue;
      }
      const list = out[span.key];
      if (Array.isArray(list)) list.push(value);
      else out[span.key] = [value];
    }
    return out;
  }
}

/**
 * Streaming token scanner for Responses `input[].type === "item_reference"` entries on Tier B/C bodies.
 * Matches `@gray/continuation` `continuationReferences` exactly (including serde_json last-key-wins for
 * duplicate `"input"`, `"type"`, and `"id"` keys, `MAX_ITEM_REFERENCES` distinct-ID cap, and
 * `MAX_REFERENCE_BYTES` UTF-8 byte cap) while holding at most 256 short strings in memory.
 */
export class ItemReferenceScan {
  private depth = 0;
  private expectKey = false;
  private inInput = false;
  private inputShape: "pending" | "array" | "other" = "pending";
  private inElemObject = false;
  private elemExpectKey = false;
  private elemKey: string | null = null;
  private elemTypeIsRef = false;
  private elemId: { readonly kind: "absent" } | { readonly kind: "invalid" } | { readonly kind: "valid"; readonly value: string } = { kind: "absent" };
  private readonly seen = new Set<string>();
  private readonly ids: string[] = [];
  private invalid = false;

  static of(protocol: Protocol): ItemReferenceScan | null {
    return protocol === "open_ai_responses" ? new ItemReferenceScan() : null;
  }

  /** Distinct valid `item_reference` IDs in body order, or `null` when an invalid entry or overflow occurred. */
  result(): readonly string[] | null {
    return this.invalid ? null : this.ids;
  }

  readonly listen: LayoutListener = (token, value) => {
    switch (token) {
      case TokenType.LEFT_BRACE:
        if (this.depth === 0) {
          this.expectKey = true;
        } else if (this.depth === 1 && this.inInput) {
          this.inputShape = "other";
        } else if (this.depth === 2 && this.inInput && this.inputShape === "array") {
          this.inElemObject = true;
          this.elemExpectKey = true;
          this.elemKey = null;
          this.elemTypeIsRef = false;
          this.elemId = { kind: "absent" };
        } else if (this.depth === 3 && this.inElemObject && !this.elemExpectKey && this.elemKey !== null) {
          if (this.elemKey === "type") this.elemTypeIsRef = false;
          else if (this.elemKey === "id") this.elemId = { kind: "invalid" };
          this.elemKey = null;
        }
        this.depth += 1;
        return;
      case TokenType.LEFT_BRACKET:
        if (this.depth === 1 && this.inInput) {
          this.inputShape = "array";
        } else if (this.depth === 3 && this.inElemObject && !this.elemExpectKey && this.elemKey !== null) {
          if (this.elemKey === "type") this.elemTypeIsRef = false;
          else if (this.elemKey === "id") this.elemId = { kind: "invalid" };
          this.elemKey = null;
        }
        this.depth += 1;
        return;
      case TokenType.RIGHT_BRACE:
        this.depth -= 1;
        if (this.depth === 2 && this.inElemObject) {
          if (this.elemTypeIsRef && !this.invalid) {
            if (this.elemId.kind !== "valid") {
              this.invalid = true;
              this.seen.clear();
              this.ids.length = 0;
            } else if (!this.seen.has(this.elemId.value)) {
              if (this.seen.size >= MAX_ITEM_REFERENCES) {
                this.invalid = true;
                this.seen.clear();
                this.ids.length = 0;
              } else {
                this.seen.add(this.elemId.value);
                this.ids.push(this.elemId.value);
              }
            }
          }
          this.inElemObject = false;
          this.elemExpectKey = false;
          this.elemKey = null;
          this.elemTypeIsRef = false;
          this.elemId = { kind: "absent" };
        } else if (this.depth === 1 && this.inInput) {
          this.inputShape = "other";
        }
        return;
      case TokenType.RIGHT_BRACKET:
        this.depth -= 1;
        if (this.depth === 1 && this.inInput) this.inputShape = "other";
        return;
      case TokenType.COMMA:
        if (this.depth === 1) {
          this.inInput = false;
          this.expectKey = true;
        } else if (this.depth === 3 && this.inElemObject) {
          this.elemExpectKey = true;
          this.elemKey = null;
        }
        return;
      case TokenType.STRING:
        if (this.depth === 1 && this.expectKey) {
          this.expectKey = false;
          if (value === "input") {
            this.inInput = true;
            this.inputShape = "pending";
            this.invalid = false;
            this.seen.clear();
            this.ids.length = 0;
          } else {
            this.inInput = false;
          }
          return;
        }
        if (this.depth === 3 && this.inElemObject) {
          if (this.elemExpectKey) {
            this.elemKey = value as string;
            this.elemExpectKey = false;
          } else if (this.elemKey !== null) {
            const s = value as string;
            if (this.elemKey === "type") {
              this.elemTypeIsRef = s === "item_reference";
            } else if (this.elemKey === "id") {
              this.elemId =
                s.length > 0 && s.length <= MAX_REFERENCE_BYTES && UTF8_ENCODER.encode(s).byteLength <= MAX_REFERENCE_BYTES
                  ? { kind: "valid", value: s }
                  : { kind: "invalid" };
            }
            this.elemKey = null;
          }
        }
        return;
      case TokenType.COLON:
        return;
      default:
        if (this.depth === 3 && this.inElemObject && !this.elemExpectKey && this.elemKey !== null) {
          if (this.elemKey === "type") this.elemTypeIsRef = false;
          else if (this.elemKey === "id") this.elemId = { kind: "invalid" };
          this.elemKey = null;
        }
        return;
    }
  };
}

type OpaqueFrame =
  | { readonly kind: "object"; expectKey: boolean; key: string | null; encrypted: StateBinding | null }
  | { readonly kind: "array" };

/**
 * Streaming token scanner for opaque provider-bound state inside the skipped conversation member of
 * Tier B/C bodies, using O(nesting depth) memory and retaining zero string values:
 * - `open_ai_responses`: any object inside the last top-level `input` whose final `encrypted_content`
 *   property is a non-empty string;
 * - `anthropic_messages`: any block inside the last top-level `messages[].content[]` whose final
 *   `type` is `"thinking"` with non-empty string `signature`, or `"redacted_thinking"` with non-empty
 *   string `data`.
 */
export class OpaqueStateScan {
  private readonly mode: "responses" | "anthropic";
  private depth = 0;
  private expectKey = false;
  private inField = false;
  private fieldShape: "pending" | "array" | "other" = "pending";
  private readonly frames: OpaqueFrame[] = [];
  // Anthropic message/block state (zero allocations).
  private inMsg = false;
  private msgExpectKey = false;
  private msgKey: string | null = null;
  private msgInContent = false;
  private msgContentShape: "pending" | "array" | "other" = "pending";
  private msgState: StateBinding | null = null;
  private inBlock = false;
  private blockExpectKey = false;
  private blockKey: string | null = null;
  private blockType: "thinking" | "redacted_thinking" | "other" = "other";
  private blockSignature: StateBinding | null = null;
  private blockData: StateBinding | null = null;
  private detected: StateBinding | null = null;

  private constructor(mode: "responses" | "anthropic") {
    this.mode = mode;
  }

  static of(protocol: Protocol): OpaqueStateScan | null {
    if (protocol === "open_ai_responses") return new OpaqueStateScan("responses");
    if (protocol === "anthropic_messages") return new OpaqueStateScan("anthropic");
    return null;
  }

  /** The strictest binding of the state found; null when there is none. */
  get found(): StateBinding | null {
    return this.detected;
  }

  readonly listen: LayoutListener = (token, value) => {
    if (this.mode === "responses") this.listenResponses(token, value);
    else this.listenAnthropic(token, value);
  };

  private listenResponses(token: TokenType, value: unknown): void {
    switch (token) {
      case TokenType.LEFT_BRACE:
        if (this.depth === 0) {
          this.expectKey = true;
        } else if (this.inField) {
          if (this.depth >= 2) {
            const top = this.frames[this.frames.length - 1];
            if (top?.kind === "object" && !top.expectKey && top.key !== null) {
              if (top.key === "encrypted_content") top.encrypted = null;
              top.key = null;
            }
          }
          this.frames.push({ kind: "object", expectKey: true, key: null, encrypted: null });
        }
        this.depth += 1;
        return;
      case TokenType.LEFT_BRACKET:
        if (this.inField) {
          if (this.depth >= 2) {
            const top = this.frames[this.frames.length - 1];
            if (top?.kind === "object" && !top.expectKey && top.key !== null) {
              if (top.key === "encrypted_content") top.encrypted = null;
              top.key = null;
            }
          }
          this.frames.push({ kind: "array" });
        }
        this.depth += 1;
        return;
      case TokenType.RIGHT_BRACE:
        this.depth -= 1;
        if (this.inField && this.frames.length > 0) {
          const popped = this.frames.pop();
          if (popped?.kind === "object") this.detected = stricter(this.detected, popped.encrypted);
        }
        return;
      case TokenType.RIGHT_BRACKET:
        this.depth -= 1;
        if (this.inField && this.frames.length > 0) this.frames.pop();
        return;
      case TokenType.COMMA:
        if (this.depth === 1) {
          this.inField = false;
          this.expectKey = true;
        } else if (this.inField && this.frames.length > 0) {
          const top = this.frames[this.frames.length - 1];
          if (top?.kind === "object") {
            top.expectKey = true;
            top.key = null;
          }
        }
        return;
      case TokenType.STRING:
        if (this.depth === 1 && this.expectKey) {
          this.expectKey = false;
          if (value === "input") {
            this.inField = true;
            this.detected = null;
            this.frames.length = 0;
          } else {
            this.inField = false;
          }
          return;
        }
        if (this.inField && this.frames.length > 0) {
          const top = this.frames[this.frames.length - 1];
          if (top?.kind === "object") {
            if (top.expectKey) {
              top.key = value as string;
              top.expectKey = false;
            } else if (top.key !== null) {
              if (top.key === "encrypted_content") top.encrypted = bindingOf("open_ai_responses", value as string);
              top.key = null;
            }
          }
        }
        return;
      case TokenType.COLON:
        return;
      default:
        if (this.inField && this.frames.length > 0) {
          const top = this.frames[this.frames.length - 1];
          if (top?.kind === "object" && !top.expectKey && top.key !== null) {
            if (top.key === "encrypted_content") top.encrypted = null;
            top.key = null;
          }
        }
        return;
    }
  }

  private listenAnthropic(token: TokenType, value: unknown): void {
    switch (token) {
      case TokenType.LEFT_BRACE:
        if (this.depth === 0) {
          this.expectKey = true;
        } else if (this.depth === 1 && this.inField) {
          this.fieldShape = "other";
        } else if (this.depth === 2 && this.inField && this.fieldShape === "array") {
          this.inMsg = true;
          this.msgExpectKey = true;
          this.msgKey = null;
          this.msgInContent = false;
          this.msgContentShape = "pending";
          this.msgState = null;
        } else if (this.depth === 3 && this.inMsg && this.msgInContent) {
          this.msgContentShape = "other";
        } else if (this.depth === 4 && this.inMsg && this.msgInContent && this.msgContentShape === "array") {
          this.inBlock = true;
          this.blockExpectKey = true;
          this.blockKey = null;
          this.blockType = "other";
          this.blockSignature = null;
          this.blockData = null;
        } else if (this.depth === 5 && this.inBlock && !this.blockExpectKey && this.blockKey !== null) {
          this.clearBlockField(this.blockKey);
          this.blockKey = null;
        }
        this.depth += 1;
        return;
      case TokenType.LEFT_BRACKET:
        if (this.depth === 1 && this.inField) {
          this.fieldShape = "array";
        } else if (this.depth === 3 && this.inMsg && this.msgInContent) {
          this.msgContentShape = "array";
        } else if (this.depth === 5 && this.inBlock && !this.blockExpectKey && this.blockKey !== null) {
          this.clearBlockField(this.blockKey);
          this.blockKey = null;
        }
        this.depth += 1;
        return;
      case TokenType.RIGHT_BRACE:
        this.depth -= 1;
        if (this.depth === 4 && this.inBlock) {
          if (this.blockType !== "other") this.msgState = stricter(this.msgState, this.blockType === "thinking" ? this.blockSignature : this.blockData);
          this.inBlock = false;
          this.blockExpectKey = false;
          this.blockKey = null;
          this.blockType = "other";
          this.blockSignature = null;
          this.blockData = null;
        } else if (this.depth === 2 && this.inMsg) {
          this.detected = stricter(this.detected, this.msgState);
          this.inMsg = false;
          this.msgExpectKey = false;
          this.msgKey = null;
          this.msgInContent = false;
          this.msgContentShape = "pending";
          this.msgState = null;
        } else if (this.depth === 1 && this.inField) {
          this.fieldShape = "other";
        }
        return;
      case TokenType.RIGHT_BRACKET:
        this.depth -= 1;
        if (this.depth === 3 && this.inMsg && this.msgInContent) this.msgContentShape = "other";
        else if (this.depth === 1 && this.inField) this.fieldShape = "other";
        return;
      case TokenType.COMMA:
        if (this.depth === 1) {
          this.inField = false;
          this.expectKey = true;
        } else if (this.depth === 3 && this.inMsg) {
          this.msgExpectKey = true;
          this.msgKey = null;
          this.msgInContent = false;
        } else if (this.depth === 5 && this.inBlock) {
          this.blockExpectKey = true;
          this.blockKey = null;
        }
        return;
      case TokenType.STRING:
        if (this.depth === 1 && this.expectKey) {
          this.expectKey = false;
          if (value === "messages") {
            this.inField = true;
            this.fieldShape = "pending";
            this.detected = null;
          } else {
            this.inField = false;
          }
          return;
        }
        if (this.depth === 3 && this.inMsg && this.msgExpectKey) {
          this.msgKey = value as string;
          this.msgExpectKey = false;
          if (this.msgKey === "content") {
            this.msgInContent = true;
            this.msgContentShape = "pending";
            this.msgState = null;
          } else {
            this.msgInContent = false;
          }
          return;
        }
        if (this.depth === 5 && this.inBlock) {
          if (this.blockExpectKey) {
            this.blockKey = value as string;
            this.blockExpectKey = false;
          } else if (this.blockKey !== null) {
            const s = value as string;
            if (this.blockKey === "type") {
              this.blockType = s === "thinking" ? "thinking" : s === "redacted_thinking" ? "redacted_thinking" : "other";
            } else if (this.blockKey === "signature") {
              this.blockSignature = bindingOf("anthropic_messages", s);
            } else if (this.blockKey === "data") {
              this.blockData = bindingOf("anthropic_messages", s);
            }
            this.blockKey = null;
          }
        }
        return;
      case TokenType.COLON:
        return;
      default:
        if (this.depth === 5 && this.inBlock && !this.blockExpectKey && this.blockKey !== null) {
          this.clearBlockField(this.blockKey);
          this.blockKey = null;
        }
        return;
    }
  }

  private clearBlockField(key: string): void {
    if (key === "type") this.blockType = "other";
    else if (key === "signature") this.blockSignature = null;
    else if (key === "data") this.blockData = null;
  }
}

type DuplicateKeyFrame = { readonly kind: "object"; expectKey: boolean; readonly keys: Set<string>; keyBytes: number } | { readonly kind: "array" };

/**
 * Streaming JSON duplicate-key detector (`LayoutListener`) for Tier B bodies: tracks open object key sets
 * across arbitrary nesting depths with zero AST allocation and zero value retention, stopping immediately
 * on the first repeated member name (including escaped names decoded by `Tokenizer` + `exactStrings`).
 * Bounds cumulative active key bytes across open objects against `maxActiveKeyBytes`, throwing
 * `TooManyMembers` fail-closed so a crafted 32 MiB payload with millions of unique nested keys cannot
 * exhaust isolate heap.
 */
export class DuplicateKeyScan {
  private readonly frames: DuplicateKeyFrame[] = [];
  private readonly maxActiveKeyBytes: number;
  private activeKeyBytes = 0;
  private detected = false;
  private overflowed = false;

  constructor(maxActiveKeyBytes: number = Number.MAX_SAFE_INTEGER) {
    this.maxActiveKeyBytes = maxActiveKeyBytes;
  }

  get found(): boolean {
    return this.detected;
  }

  get limitExceeded(): boolean {
    return this.overflowed;
  }

  /** Whether the next string token will be read as an object member key by this scan. */
  expectingKey(): boolean {
    if (this.detected || this.overflowed) return false;
    const top = this.frames[this.frames.length - 1];
    return top?.kind === "object" && top.expectKey;
  }

  readonly listen: LayoutListener = (token, value) => {
    if (this.detected || this.overflowed) return;
    switch (token) {
      case TokenType.LEFT_BRACE:
        this.frames.push({ kind: "object", expectKey: true, keys: new Set<string>(), keyBytes: 0 });
        return;
      case TokenType.LEFT_BRACKET:
        this.frames.push({ kind: "array" });
        return;
      case TokenType.RIGHT_BRACE:
      case TokenType.RIGHT_BRACKET: {
        const popped = this.frames.pop();
        if (popped?.kind === "object") this.activeKeyBytes -= popped.keyBytes;
        return;
      }
      case TokenType.COMMA: {
        const top = this.frames[this.frames.length - 1];
        if (top?.kind === "object") top.expectKey = true;
        return;
      }
      case TokenType.STRING: {
        const top = this.frames[this.frames.length - 1];
        if (top?.kind === "object" && top.expectKey) {
          top.expectKey = false;
          const key = value as string;
          if (top.keys.has(key)) {
            this.detected = true;
            this.frames.length = 0;
            this.activeKeyBytes = 0;
          } else {
            const keySize = memberHeldBytes(key);
            if (this.activeKeyBytes + keySize > this.maxActiveKeyBytes) {
              this.overflowed = true;
              this.frames.length = 0;
              this.activeKeyBytes = 0;
              throw new TooManyMembers(this.maxActiveKeyBytes);
            }
            top.keys.add(key);
            top.keyBytes += keySize;
            this.activeKeyBytes += keySize;
          }
        }
        return;
      }
      default:
        return;
    }
  };
}

/**
 * Streaming check for duplicate JSON keys anywhere in `bytes` (zero full-document AST allocation).
 * Re-throws `TooManyMembers` when active nested key storage exceeds `heldMax`; returns `false` if
 * `bytes` is not valid JSON object text (callers validate JSON separately).
 */
export function hasDuplicateKeysBytes(bytes: Uint8Array, heldMax: number = Number.MAX_SAFE_INTEGER): boolean {
  const dup = new DuplicateKeyScan(heldMax);
  try {
    locateMembers(bytes, heldMax, dup.listen, { valueLimit: 0, prefixUnits: 0, keepWhole: () => dup.expectingKey() });
    if (dup.limitExceeded) throw new TooManyMembers(heldMax);
    return dup.found;
  } catch (error) {
    if (error instanceof BodyScanTrapError || error instanceof TooManyMembers) throw error;
    return false;
  }
}

/** Top-level control keys inspected by lane declared rewrites (`planOps`, `peerHopBody`) without parsing conversation arrays. */
export const REWRITE_CONTROL_KEYS: ReadonlySet<string> = new Set([
  "model",
  "models",
  "provider",
  "routing",
  "max_tokens",
  "max_completion_tokens",
  "max_output_tokens",
  "stream_options",
  "stream",
  "store",
  "service_tier",
  "metadata",
  "user",
  "safety_identifier",
]);

/**
 * Zero-AST reader of the small top-level control members needed by `planOps` and `peerHopBody`.
 * Uses `layout` directly (O(1)) when available, or streams `locateMembers(bytes)` without materializing
 * conversation arrays (`messages`, `input`, `contents`). For Responses `input`, inspects only the first
 * byte at `valueStart` (`0x22` `"`) to detect string `input` for Codex `wrap_input_text`.
 */
export function readTopLevelRewriteView(
  bytes: Uint8Array,
  options?: { readonly layout?: BodyLayout | null; readonly keys?: ReadonlySet<string>; readonly checkInputString?: boolean },
): { readonly ok: true; readonly value: JsonObject; readonly inputIsString: boolean } | { readonly ok: false; readonly reason: "invalid_json" | "duplicate_key" } {
  const keys = options?.keys ?? REWRITE_CONTROL_KEYS;
  const checkInputString = options?.checkInputString ?? true;
  let layout = options?.layout ?? null;
  if (layout === null) {
    try {
      const raw = locateMembers(bytes);
      const deduped = lastOfEach(raw);
      if (deduped.members.length !== raw.members.length) return { ok: false, reason: "duplicate_key" };
      layout = deduped;
    } catch (error) {
      if (error instanceof BodyScanTrapError) throw error;
      return { ok: false, reason: "invalid_json" };
    }
  }
  const value: JsonObject = {};
  let inputIsString = false;
  for (const member of layout.members) {
    if (checkInputString && member.key === "input") {
      if (member.valueStart < member.valueEnd && bytes[member.valueStart] === 0x22) {
        inputIsString = true;
        value.input = "";
      }
      continue;
    }
    if (!keys.has(member.key)) continue;
    try {
      const read = readSerdeBytes(bytes.subarray(member.valueStart, member.valueEnd));
      if (read.duplicateKeys) return { ok: false, reason: "duplicate_key" };
      value[member.key] = read.value;
    } catch {
      return { ok: false, reason: "invalid_json" };
    }
  }
  return { ok: true, value, inputIsString };
}

/** Parsed result of a `count_tokens` request body across Tier A (whole) and Tier B (streaming layout, zero conversation AST). */
export type ParsedCountBody =
  | {
      readonly ok: true;
      readonly whole: boolean;
      readonly value: JsonObject;
      readonly layout: BodyLayout | null;
      readonly collapsed: ReadonlyMap<string, Json>;
      readonly duplicateKeys: boolean;
    }
  | { readonly ok: false; readonly error: ApiError };

/**
 * Parses a `count_tokens` JSON body (`anthropic_messages` or `gemini`):
 * - Tier A (`bytes.length <= parseMax`): parses whole via `readSerdeBytes`.
 * - Tier B (`bytes.length > parseMax`): uses streaming `locateMembers` + optional `DuplicateKeyScan`,
 *   skipping large conversation arrays (`messages`, `system`, `contents`, or inner `generateContentRequest.contents`)
 *   and substituting an empty placeholder array only after verifying the raw JSON value starts with `[`,
 *   so 32 MiB `count_tokens` bodies never materialize a multi-tens-of-MiB V8 AST.
 */
export function parseCountBodyHeld(
  protocol: Protocol,
  bytes: Uint8Array,
  parseMax: number,
  detectDuplicates: boolean,
  preScan?: FusedBodyScan,
): ParsedCountBody {
  if (bytes.length <= parseMax) {
    let read: ReturnType<typeof readSerdeBytes>;
    try {
      read = readSerdeBytes(bytes, preScan);
    } catch (error) {
      if (error instanceof BodyScanTrapError) return { ok: false, error: new ApiError(500, "internal_error") };
      return { ok: false, error: new ApiError(400, "invalid_json") };
    }
    if (!isObject(read.value)) return { ok: false, error: new ApiError(400, "invalid_json") };
    return {
      ok: true,
      whole: true,
      value: read.value,
      layout: null,
      collapsed: new Map(),
      duplicateKeys: read.duplicateKeys,
    };
  }
  const dup = detectDuplicates ? new DuplicateKeyScan(parseMax) : null;
  let rawLayout: BodyLayout;
  try {
    rawLayout =
      dup === null
        ? locateMembers(bytes, parseMax)
        : locateMembers(bytes, parseMax, dup.listen, { valueLimit: 0, prefixUnits: 0, keepWhole: () => dup.expectingKey() });
  } catch (error) {
    if (error instanceof BodyScanTrapError) return { ok: false, error: new ApiError(500, "internal_error") };
    if (error instanceof TooManyMembers) return { ok: false, error: membersTooMany(error.limit) };
    return { ok: false, error: new ApiError(400, "invalid_json") };
  }
  if (dup?.limitExceeded) return { ok: false, error: membersTooMany(parseMax) };
  const layout = lastOfEach(rawLayout);
  const topDuplicate = rawLayout.members.length !== layout.members.length;
  const value: JsonObject = {};
  const collapsed = new Map<string, Json>();
  let anyNestedDuplicate = false;

  if (protocol === "gemini") {
    for (const m of layout.members) {
      if (m.key === "contents") {
        // Preserve JSON array shape check for `countTarget` without materializing `contents`.
        value.contents = m.valueStart < m.valueEnd && bytes[m.valueStart] === 0x5b ? [] : null;
        continue;
      }
      if (m.key === "generateContentRequest") {
        // Fail closed for Tier B Gemini `generateContentRequest` wrappers: nested `/generateContentRequest/contents`
        // cannot use top-level zero-AST splicing or `handlesInSpan`, and parsing 32 MiB via `parseTree` risks OOM.
        return {
          ok: false,
          error: new ApiError(413, "request_body_limit")
            .withMessage(
              `Gemini countTokens requests using \`generateContentRequest\` are limited to ${formatMiB(parseMax)} (${parseMax} bytes); this request is ${formatMiB(bytes.length)} (${bytes.length} bytes). Use top-level \`contents\` for larger requests.`,
            )
            .withMeta("limit_bytes", BigInt(parseMax)),
        };
      }
      try {
        const read = readSerdeBytes(bytes.subarray(m.valueStart, m.valueEnd));
        value[m.key] = read.value;
        if (read.duplicateKeys) {
          anyNestedDuplicate = true;
          collapsed.set(m.key, read.value);
        }
      } catch {
        return { ok: false, error: new ApiError(400, "invalid_json") };
      }
    }
  } else {
    const conv = conversationFields(protocol);
    for (const m of layout.members) {
      if (conv.includes(m.key)) {
        if (m.key === "messages") {
          value.messages = m.valueStart < m.valueEnd && bytes[m.valueStart] === 0x5b ? [] : null;
        }
        continue;
      }
      try {
        const read = readSerdeBytes(bytes.subarray(m.valueStart, m.valueEnd));
        value[m.key] = read.value;
        if (read.duplicateKeys) {
          anyNestedDuplicate = true;
          collapsed.set(m.key, read.value);
        }
      } catch {
        return { ok: false, error: new ApiError(400, "invalid_json") };
      }
    }
  }
  return {
    ok: true,
    whole: false,
    value,
    layout,
    collapsed,
    duplicateKeys: (dup?.found ?? false) || topDuplicate || anyNestedDuplicate,
  };
}

/**
 * The members other than the conversation, parsed as serde_json reads them, and the canonical
 * projection with an empty conversation. Whole-body nesting depth (`SERDE_MAX_DEPTH`) is enforced
 * during the layout scan (`locateMembers` / `locateMembersStream`), including inside unread
 * conversation members, matching `parseClientBody` and Rust `serde_json`.
 */
function fromMembers(
  protocol: Protocol,
  tier: "B" | "C",
  layout: BodyLayout,
  span: (m: MemberSpan) => Uint8Array,
  modelPath: string | null,
  bytes: Uint8Array | null,
  take: TakeFromBody | null,
  breakpoints: JsonObject | null,
  scrubbed: readonly ScrubSpan[],
  itemReferences: readonly string[] | null,
  scannedState: StateBinding | null,
  scannedDuplicateKeys?: boolean,
): ParsedRequest | ApiError {
  const conversation = conversationFields(protocol);
  const value: JsonObject = {};
  const collapsed = new Map<string, Json>();
  for (const m of layout.members) {
    if (conversation.includes(m.key)) continue;
    try {
      const read = readSerdeBytes(span(m));
      value[m.key] = read.value;
      if (read.duplicateKeys) collapsed.set(m.key, read.value);
    } catch (error) {
      return refusal(protocol, error);
    }
  }
  const taken = take?.(value) ?? null;
  if (taken !== null) return taken;
  // A member the take removed is never sent again as serde_json writes it.
  if (!Object.hasOwn(value, "provider")) collapsed.delete("provider");
  const listed = withModels(protocol, value);
  if (listed instanceof ApiError) return listed;
  collapsed.delete("models");
  let canonical: CanonicalRequest;
  try {
    canonical = parseRequest(protocol, modelPath, { ...value, ...emptyConversation(protocol) });
  } catch (error) {
    return refusal(protocol, error);
  }
  const body: ClientBody | null = bytes === null ? null : { bytes, value, duplicateKeys: false };
  // `value` leaves the conversation out, where alone an Anthropic body holds state.
  const opaqueProviderState = scannedState !== null || hasOpaqueProviderState(protocol, value);
  const accountBoundState = scannedState === "account" || hasAccountBoundState(protocol, value);
  const duplicateKeys = scannedDuplicateKeys === undefined ? undefined : scannedDuplicateKeys || collapsed.size > 0;
  return {
    tier,
    value,
    canonical,
    layout,
    body,
    collapsed,
    whole: false,
    breakpoints,
    scrubbed,
    itemReferences,
    opaqueProviderState,
    accountBoundState,
    ...(duplicateKeys === undefined ? {} : { duplicateKeys }),
    ...listed,
  };
}

/**
 * The conversation a projection of a body not read whole stands in for its own (`fromMembers`): an empty list in
 * the field each protocol's parser reads it from. A Responses body names its turns in `input` and a Gemini body in
 * `contents`; both are refused without them, so an empty `messages` refused every Responses and Gemini generation
 * body above BODY_PARSE_MAX_BYTES with 400 invalid_protocol_request, where the server parses the whole body.
 */
function emptyConversation(protocol: Protocol): JsonObject {
  switch (protocol) {
    case "open_ai_responses":
      return { input: [] };
    case "gemini":
      return { contents: [] };
    default:
      return { messages: [] };
  }
}

/**
 * A string or number of a tier C body longer than the scan holds (`locateMembersStream`): the body is
 * refused with 413, Gray's own limit (`parseStored`).
 */
export class TokenTooLong extends Error {
  override readonly name = "TokenTooLong";
  readonly limit: number;
  constructor(limit: number) {
    super(`a JSON value of the body is longer than ${limit} bytes`);
    this.limit = limit;
  }
}

/**
 * The layout scan's tokenizer. The scan never reads a number's value, so a number is not parsed
 * (`parseNumber`, the tokenizer's documented override): the partial tokens below would otherwise
 * parse a long number again at every chunk. Its strings are read by @gray/protocol's `exactStrings`
 * builder: the library's own drops a U+FEFF at the start of a decoded piece, and a member key
 * `"\uFEFFmodel"` read as `"model"` would let the layout splice the route's model into the wrong
 * member while the upstream reads the other. It refuses a byte order mark wherever it is
 * (`refuseByteOrderMark`): the library skips one before the first key, `{` EF BB BF `"model":...` among
 * them, and every offset after it would be 3 bytes short.
 */
class LayoutTokenizer extends Tokenizer {
  constructor() {
    super({ stringBufferSize: 0, emitPartialTokens: true });
    exactStrings(this);
    refuseByteOrderMark(this);
  }

  protected override parseNumber(): number {
    return 0;
  }
}

/** The most the layout scan hands its tokenizer at once (the chunk workerd's own body streams deliver, upstream.ts UPSTREAM_BODY_CHUNK_BYTES). */
export const LAYOUT_WRITE_BYTES = 4096;

/**
 * The layout of a body too large to hold (tier C), read from its stored object with the same
 * tokenizer `locateMembers` uses, fed chunk by chunk. The tokenizer assembles each string (and each
 * number) whole before it hands it over, so the longest one is what the scan holds at once: a base64
 * image of tens of MB, or one string as long as the API's own limit (512 MiB for OpenAI). That is
 * bounded: the tokenizer reports the value it is in the middle of at the end of every write of at most
 * LAYOUT_WRITE_BYTES (`emitPartialTokens`), and a value longer than `tokenMax` bytes ends the scan with `TokenTooLong`
 * before more of it is held. `parseStored` sets `tokenMax` to BODY_RAW_MAX_BYTES, the most of one
 * body the gateway holds anyway (tier B). Its members are held as records until the scan ends, at most
 * `heldMax` bytes of them (`memberHeldBytes`): past that none is kept, and the scan ends with
 * `TooManyMembers` once the chunk is read.
 */
export async function locateMembersStream(stream: ReadableStream<Uint8Array>, tokenMax: number = Number.MAX_SAFE_INTEGER, heldMax: number = Number.MAX_SAFE_INTEGER, listen?: LayoutListener): Promise<BodyLayout> {
  let depth = 0;
  let open = -1;
  let close = -1;
  const members: MemberSpan[] = [];
  let key: { key: string; start: number } | undefined;
  let colon = -1;
  // Whitespace around a value is trimmed from its span later, by reading the value's own bytes:
  // here the span runs from after the colon to the separator.
  const pending: { key: string; keyStart: number; from: number; to: number }[] = [];
  let held = 0;
  const finish = (separator: number) => {
    if (key === undefined || colon < 0) throw new Error("body layout: member without key or colon");
    held += memberHeldBytes(key.key);
    if (held <= heldMax) pending.push({ key: key.key, keyStart: key.start, from: colon + 1, to: separator });
    key = undefined;
    colon = -1;
  };
  const tokenizer = new LayoutTokenizer();
  /** Bytes handed to the tokenizer so far: a value in progress spans from its offset to here. */
  let written = 0;
  // Noted here and thrown after `write` returns: the tokenizer swallows what its partial number
  // tokens' callback throws.
  let tooLong = false;
  tokenizer.onToken = ({ token, value, offset, partial }) => {
    if (partial === true) {
      if ((token === TokenType.STRING || token === TokenType.NUMBER) && written - offset > tokenMax) tooLong = true;
      return;
    }
    listen?.(token, value, offset);
    switch (token) {
      case TokenType.LEFT_BRACE:
      case TokenType.LEFT_BRACKET:
        if (depth === 0) {
          if (token !== TokenType.LEFT_BRACE) throw new Error("body layout: not an object");
          open = offset;
        }
        depth += 1;
        if (depth > SERDE_MAX_DEPTH) throw new JsonError("recursion limit exceeded");
        return;
      case TokenType.RIGHT_BRACE:
      case TokenType.RIGHT_BRACKET:
        depth -= 1;
        if (depth === 0) {
          if (key !== undefined) finish(offset);
          close = offset;
        }
        return;
      case TokenType.COMMA:
        if (depth === 1) finish(offset);
        return;
      case TokenType.COLON:
        if (depth === 1) colon = offset;
        return;
      case TokenType.STRING:
        if (depth === 1 && key === undefined) key = { key: value as string, start: offset };
        return;
      default:
        return;
    }
  };
  tokenizer.onError = (error) => {
    throw error;
  };
  const reader = stream.getReader();
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      // At most LAYOUT_WRITE_BYTES a write: a value longer than tokenMax is then always seen in progress
      // (a partial token) before it is held whole, whatever size the chunks come in (a decrypted spool's
      // are 64 KiB).
      for (let at = 0; at < value.length; at += LAYOUT_WRITE_BYTES) {
        const slice = value.subarray(at, Math.min(value.length, at + LAYOUT_WRITE_BYTES));
        written += slice.length;
        tokenizer.write(slice);
        if (tooLong) throw new TokenTooLong(tokenMax);
        if (held > heldMax) throw new TooManyMembers(heldMax);
      }
    }
  } catch (error) {
    reader.cancel().catch(() => {});
    throw error;
  }
  if (open < 0 || close < 0) throw new Error("body layout: not a complete object");
  for (const p of pending) members.push({ key: p.key, keyStart: p.keyStart, valueStart: p.from, valueEnd: p.to });
  return { open, close, members };
}

/**
 * 413 for a tier C body with a value longer than the gateway holds of one (Gray's limit, not the
 * API's): the server reads a body within its memory budget and answers a body it cannot hold the
 * same way, `request_body_limit` with `limit_source` `gateway_memory` (inference.rs `memory_refusal`).
 */
export function valueTooLong(limit: number): ApiError {
  return new ApiError(413, "request_body_limit")
    .withMessage(
      `One string or number in this request body is longer than ${limit} bytes, the most of one value Gray holds while it reads a body this large. Send a file this large by URL or through the provider's file API, or split it.`,
    )
    .withMeta("limit_bytes", BigInt(limit))
    .withMeta("limit_source", "gateway_memory");
}

/**
 * 413 for a Responses body too large to parse whole that names more reasoning items only a translation reads than
 * Gray holds the places of while it reads the body (`ScrubSpansTooMany`): Gray's limit, as for too many top-level
 * fields (`membersTooMany`); the server parses such a body under its memory budget (`memory_refusal`).
 */
export function scrubbedTooMany(limit: number): ApiError {
  return new ApiError(413, "request_body_limit")
    .withMessage(
      `This request body's input carries so many reasoning items from earlier translated turns that Gray would hold more than ${limit} bytes of their places while it reads a body this large. Send fewer of them.`,
    )
    .withMeta("limit_bytes", BigInt(limit))
    .withMeta("limit_source", "gateway_memory");
}

/**
 * 413 for a body too large to parse whole whose top-level members take more than `limit` bytes to hold
 * while its layout is read (`TooManyMembers`): Gray's limit, as for one value too long (`valueTooLong`).
 * The server parses such a body under its memory budget and refuses it the same way once the parse
 * needs more than the budget grants (`from_slice_metered`, inference.rs `memory_refusal`).
 */
export function membersTooMany(limit: number): ApiError {
  return new ApiError(413, "request_body_limit")
    .withMessage(
      `This request body has so many top-level fields that Gray would hold more than ${limit} bytes of their names and places while it reads a body this large. Send fewer fields.`,
    )
    .withMeta("limit_bytes", BigInt(limit))
    .withMeta("limit_source", "gateway_memory");
}

/** JSON whitespace (RFC 8259): what may sit between a colon or comma and a value. */
function isWhitespace(b: number | undefined): boolean {
  return b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d;
}

/** A member span with the whitespace around its value removed, given the value's bytes. */
function trimmed(m: MemberSpan, bytes: Uint8Array): { member: MemberSpan; bytes: Uint8Array } {
  let start = 0;
  let end = bytes.length;
  while (start < end && isWhitespace(bytes[start])) start++;
  while (end > start && isWhitespace(bytes[end - 1])) end--;
  return { member: { ...m, valueStart: m.valueStart + start, valueEnd: m.valueStart + end }, bytes: bytes.subarray(start, end) };
}

/**
 * A tier C body: its layout from the stored object, read through once from its start (`open`: spool.ts
 * `spoolPlaintext`, decrypted as it is read; no value longer than `tokenMax` bytes, see
 * `locateMembersStream`), then the members other than the conversation, at most `smallMax` bytes in all,
 * read in order on a second pass from the start (a sealed spool reads only from its start). A spool that is
 * gone, cut short or not what was stored is 503 `request_body_store_unavailable`, never the client's error.
 */
export async function parseStored(
  protocol: Protocol,
  open: () => Promise<ReadableStream<Uint8Array> | null>,
  smallMax: number,
  modelPath: string | null,
  tokenMax: number = Number.MAX_SAFE_INTEGER,
  take: TakeFromBody | null = null,
): Promise<ParsedRequest | ApiError> {
  const unavailable = () => new ApiError(503, "request_body_store_unavailable");
  let layout: BodyLayout;
  const scan = BreakpointScan.of(protocol, smallMax);
  const scrub = ScrubScan.of(protocol, smallMax);
  const itemRefs = ItemReferenceScan.of(protocol);
  const opaque = OpaqueStateScan.of(protocol);
  const text = ConversationTextScan.of(protocol);
  let scrubbed: ScrubSpan[];
  try {
    const plain = await open();
    if (plain === null) return unavailable();
    // Its members held as records within what a document parsed whole may take (`smallMax`), the conversation's
    // elements that may state a cache breakpoint within as much again (`BreakpointScan`), and the places of the
    // reasoning items only a translation reads within as much again (`ScrubScan`).
    layout = lastOfEach(await locateMembersStream(plain, tokenMax, smallMax, listeners(scan?.listen, scrub?.listen, itemRefs?.listen, opaque?.listen, text.listen)));
    scrubbed = scrub?.spans(layout) ?? [];
  } catch (error) {
    if (error instanceof TokenTooLong) return valueTooLong(error.limit);
    if (error instanceof TooManyMembers) return membersTooMany(error.limit);
    if (error instanceof ScrubSpansTooMany) return scrubbedTooMany(error.limit);
    if (error instanceof SpoolBroken) return unavailable();
    return new ApiError(400, "invalid_json");
  }
  const conversation = conversationFields(protocol);
  let total = 0;
  for (const m of layout.members) {
    if (conversation.includes(m.key)) continue;
    total += m.valueEnd - m.valueStart;
    if (total > smallMax) {
      return new ApiError(413, "request_body_limit").withMessage(
        `The fields of this request other than its conversation are larger than ${smallMax} bytes, which Gray reads of a request this large.`,
      );
    }
  }
  // The members other than the conversation, and the conversation's elements that may state a cache breakpoint
  // (which lie inside conversation members, never inside another member), read in the body's order: the cursor
  // only moves forward.
  const wanted = scan?.wanted(layout) ?? [];
  const reads: ({ readonly member: MemberSpan } | { readonly span: ElementSpan })[] = [
    ...layout.members.filter((m) => !conversation.includes(m.key)).map((member) => ({ member })),
    ...wanted.map((span) => ({ span })),
  ];
  const startOf = (r: (typeof reads)[number]) => ("member" in r ? r.member.valueStart : r.span.start);
  reads.sort((a, b) => startOf(a) - startOf(b));
  const read = new Map<string, Uint8Array>();
  const trimmedOf = new Map<string, MemberSpan>();
  const spanBytes = new Map<ElementSpan, Uint8Array>();
  let cursor: PlainCursor | null = null;
  try {
    for (const r of reads) {
      if (cursor === null) {
        const again = await open();
        if (again === null) return unavailable();
        cursor = new PlainCursor(again);
      }
      if ("span" in r) {
        await cursor.skipTo(r.span.start);
        spanBytes.set(r.span, await cursor.take(r.span.end - r.span.start));
        continue;
      }
      const m = r.member;
      await cursor.skipTo(m.valueStart);
      const t = trimmed(m, await cursor.take(m.valueEnd - m.valueStart));
      trimmedOf.set(m.key, t.member);
      read.set(t.member.key, t.bytes);
    }
  } catch (error) {
    if (error instanceof SpoolBroken) return unavailable();
    throw error;
  } finally {
    await cursor?.cancel();
  }
  // Conversation members keep their untrimmed spans: they are copied, never parsed or replaced.
  const members = layout.members.map((m) => trimmedOf.get(m.key) ?? m);
  const exact: BodyLayout = { open: layout.open, close: layout.close, members };
  const breakpoints = scan === null ? {} : scan.read(layout, (span) => spanBytes.get(span) ?? new Uint8Array(0));
  return withText(
    fromMembers(
      protocol,
      "C",
      exact,
      (m) => read.get(m.key) ?? new Uint8Array(0),
      modelPath,
      null,
      take,
      breakpoints,
      scrubbed,
      itemRefs === null ? [] : itemRefs.result(),
      opaque?.found ?? null,
    ),
    text,
  );
}
