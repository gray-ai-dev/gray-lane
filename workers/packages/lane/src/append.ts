/**
 * `F`, the lane's append function, and the only way bytes are added to a customer's request.
 *
 * F(received_bytes, protocol, appends) -> forwarded_bytes
 *
 * F scans the customer's UTF-8 bytes in a single pass to validate strict UTF-8 and strict RFC 8259
 * JSON and locate the one field the appends target, then splices the encoded template bytes
 * directly into a `Uint8Array` at those byte offsets. Nothing else is decoded or touched:
 * whitespace, member order, escape sequences, number literals (`0.7`, `1e-3`), the customer's own
 * `cache_control` blocks, multi-megabyte base64 media strings and every other byte stay exactly as
 * received. There is no parse-and-reserialize step, so the "only the declared appends differ" claim
 * of the lane (review.md section 2.3) is a property of the implementation and not a hope about a
 * serializer.
 *
 * The insertion points are structural, and that is the whole byte rule:
 * - inside a JSON string (Anthropic's string `system`, Responses' string `instructions`): right
 *   after the opening quote for a start position, right before the closing quote for an end one, so
 *   the customer's own string bytes remain a contiguous region, verbatim;
 * - inside an array (Anthropic's `system` blocks, Chat Completions' `messages`): right after `[` for
 *   a start position, right before `]` for an end one, with the comma the spliced element needs
 *   (the last leading `system`/`developer` message for `instructions_after`);
 * - a member that is absent (`system`, `instructions`): right after the top-level `{`, as the first
 *   member.
 *
 * So the inserted bytes are always a run at a structural boundary of the original text, and the
 * original text never moves. `insertions` reports where they landed, in UTF-16 code units of the
 * forwarded text, which is what the byte-preservation test removes to recover the received bytes.
 *
 * When the target field is *absent* (`system`, `instructions`, or a Chat `messages` with no leading
 * system/developer message), the start and end positions produce the same bytes for one append: the
 * new member holds the text either way, and the front of `messages` is where both groups go. The
 * recorded `position` is then **descriptive only** — it says which registered position the relay's
 * module selected, not something the bytes prove. Verification recomputes F with the position the
 * receipt records (see `verifyForwarded`), and because both positions produce exactly those bytes,
 * the recomputation matches either way. No content can hide behind this: the appended text and its
 * `text_sha256` are still exactly what the receipt lists. VERIFY.md L-3 records the property; the
 * byte rule is intentionally unchanged (the owner's decision).
 *
 * Rules that F refuses rather than guesses (every one is a typed refusal):
 * - a body that is not strict UTF-8, or starts with a BOM;
 * - a body that is not strict RFC 8259 JSON: comments and trailing commas are refused, because the
 *   lane's parser is the vendor's and a body that two parsers read differently is not a body the
 *   lane can promise anything about;
 * - a duplicate member name in either object F reads: the top-level object and every Chat
 *   Completions `messages` element. The rule is deliberately about the whole object, not only the
 *   member F writes (`system`, `role`): a body whose meaning depends on which of two equal members
 *   a parser picks is not a body this lane can promise anything about, and the vendor's parser is
 *   not the one that decides here. So `{"content":"a","content":"b"}` in a message and a duplicated
 *   `model` at the top level are refused too, at the cost of bodies the vendor would accept. That is
 *   the owner's decision (strict rule kept, VERIFY.md L-2): refuse, do not guess. Nested values F
 *   never reads (content blocks, tool definitions, `metadata`) are not inspected for duplicates.
 * - a target field of a type the position cannot be expressed on (`system: null`, `system: 7`,
 *   `instructions: {"a":1}`, `messages: {}`, a `messages` element that is not an object);
 * - a Chat Completions body with no `messages` array at all;
 * - a position that the request's protocol does not have, or template text with a lone surrogate.
 *
 * Serialization of what is inserted: compact, member order as written in the source below, strings
 * escaped by @gray/json's `toJsonString` — for a well-formed string exactly `JSON.stringify`, the
 * same escape set serde_json writes (`"`, `\`, \b \f \n \r \t, and `\u00XX` lower-case for the other
 * control characters) — so an inserted string reads back as the template text and nothing else.
 *
 * F adds no separators between two templates at the same position: they are appended in the order
 * given, and the record of each is kept in that order. A separator belongs in the template text.
 *
 * The body is checked whether or not there is anything to append: a body two parsers read
 * differently is not a body the lane can promise anything about, so it is refused rather than
 * forwarded. With no appends, every body F accepts is forwarded byte for byte.
 */
import { PLAIN_REBUILD_MAX_DEPTH, toJsonString } from "@gray/json";
import { scanStrictJsonObject, type ScannedMember, type ScannedObject } from "./json-bytes.ts";
import {
  isLaneProtocol,
  isPosition,
  isPositionForProtocol,
  type LaneProtocol,
  type Position,
} from "./protocol.ts";
import { LaneError, refusal, type Refusal } from "./refusal.ts";
import { textSha256Hex } from "./sha256.ts";

const ENCODER = new TextEncoder();

/** One append as the host applies it: the registry's text, and where it goes. */
export interface AppendedText {
  readonly templateId: string;
  readonly position: Position;
  readonly text: string;
}

/** One append as a receipt records it (the shared wire shape's `appended[]` item). */
export interface AppliedRecord {
  readonly template_id: string;
  readonly position: Position;
  readonly text_sha256: string;
}

/** A run of inserted bytes, as an offset and a length in the forwarded text (UTF-16 code units). */
export interface Insertion {
  readonly offset: number;
  readonly length: number;
}

/** What F answers: the forwarded bytes, the records of what was appended, and where it landed. */
export interface AppendOk {
  readonly ok: true;
  readonly forwarded: Uint8Array;
  readonly applied: readonly AppliedRecord[];
  readonly insertions: readonly Insertion[];
}

/** Why F refuses a body. */
export type AppendRefusalCode =
  | "unknown_protocol"
  | "append_shape"
  | "position_protocol"
  | "invalid_text"
  | "bom"
  | "invalid_utf8"
  | "invalid_json"
  | "not_an_object"
  | "duplicate_key"
  | "unexpected_type"
  | "messages_absent";

/** One planned insertion, in both byte space (for splicing) and UTF-16 code-unit space (for `insertions`). */
export interface ByteAppendSplice {
  readonly byteOffset: number;
  readonly utf16Offset: number;
  readonly bytes: Uint8Array;
  readonly utf16Length: number;
}

/**
 * F: apply `appends` to `received` for a request of `protocol`, byte-preservingly. In the order
 * given, so a start position puts the first template first and an end position puts it first too.
 */
export function appendTemplates(
  received: Uint8Array,
  protocol: LaneProtocol,
  appends: readonly AppendedText[],
): AppendOk | Refusal<AppendRefusalCode> {
  const malformed = checkAppends(protocol, appends);
  if (malformed !== undefined) return malformed;

  const hasAppends = appends.length > 0;
  const scanned = scanStrictJsonObject(received, {
    maxDepth: PLAIN_REBUILD_MAX_DEPTH,
    duplicateKeys: "top_only",
    ...(hasAppends && protocol === "anthropic_messages" ? { trackArrayMember: "system" } : {}),
    ...(hasAppends && protocol === "open_ai_chat" ? { trackChatMessages: true } : {}),
  });
  if (!scanned.ok) return scanned;

  const planned = planAppendSplices(scanned.root, protocol, appends);
  if (!planned.ok) return planned;
  const splices = planned.splices;

  if (splices.length === 0) {
    return { ok: true, forwarded: received.slice(), applied: appends.map(appendRecord), insertions: [] };
  }

  let addedBytes = 0;
  for (const splice of splices) addedBytes += splice.bytes.length;
  const forwarded = new Uint8Array(received.length + addedBytes);
  const insertions: Insertion[] = [];
  let srcCursor = 0;
  let dstCursor = 0;
  let shiftedUtf16 = 0;
  for (const splice of splices) {
    if (splice.byteOffset < srcCursor || splice.byteOffset > received.length) {
      throw new LaneError("lane/splice", "a splice is out of order or outside the text");
    }
    const unchangedLen = splice.byteOffset - srcCursor;
    if (unchangedLen > 0) {
      forwarded.set(received.subarray(srcCursor, splice.byteOffset), dstCursor);
      dstCursor += unchangedLen;
    }
    forwarded.set(splice.bytes, dstCursor);
    dstCursor += splice.bytes.length;
    insertions.push({ offset: splice.utf16Offset + shiftedUtf16, length: splice.utf16Length });
    shiftedUtf16 += splice.utf16Length;
    srcCursor = splice.byteOffset;
  }
  if (srcCursor < received.length) {
    forwarded.set(received.subarray(srcCursor), dstCursor);
  }
  return { ok: true, forwarded, applied: appends.map(appendRecord), insertions };
}

/** The receipt record of one append: the wire shape's `{template_id, position, text_sha256}`. */
export function appendRecord(append: AppendedText): AppliedRecord {
  return { template_id: append.templateId, position: append.position, text_sha256: textSha256Hex(append.text) };
}

/**
 * Plan the ordered byte/UTF-16 splices for `appends` against an already-scanned `root`.
 * Shared between `appendTemplates` and `applyDeclaredChanges`'s single-pass fast path.
 */
export function planAppendSplices(
  root: ScannedObject,
  protocol: LaneProtocol,
  appends: readonly AppendedText[],
): { readonly ok: true; readonly splices: ByteAppendSplice[] } | Refusal<AppendRefusalCode> {
  const splices: ByteAppendSplice[] = [];
  switch (protocol) {
    case "anthropic_messages": {
      const bad = planAnthropic(root, appends, splices);
      if (bad !== undefined) return bad;
      break;
    }
    case "open_ai_chat": {
      const bad = planChat(root, appends, splices);
      if (bad !== undefined) return bad;
      break;
    }
    case "open_ai_responses": {
      const bad = planResponses(root, appends, splices);
      if (bad !== undefined) return bad;
      break;
    }
  }
  // Stable sort: two splices at one offset (an empty string with both positions, an empty array)
  // keep the order they were planned in, so a start group always precedes an end group.
  splices.sort((left, right) => left.byteOffset - right.byteOffset);
  return { ok: true, splices };
}

// ---------------------------------------------------------------------------------------------
// Anthropic Messages: `system`, a string or an array of blocks or absent.
// ---------------------------------------------------------------------------------------------

function planAnthropic(
  root: ScannedObject,
  appends: readonly AppendedText[],
  splices: ByteAppendSplice[],
): Refusal<AppendRefusalCode> | undefined {
  const startTexts = textsAt(appends, "system_start");
  const endTexts = textsAt(appends, "system_end");
  if (startTexts.length === 0 && endTexts.length === 0) return undefined;
  const system = findTopMember(root, "system");
  if (system === undefined) {
    // Absent: one new first member holding every block, start group first. Never a type change of
    // an existing member, for the reason review.md section 3.2 gives (a string `system` stays one).
    const blocks = [...startTexts, ...endTexts].map(textBlock);
    addMemberSplice(root, `"system":${inlineArray(blocks)}`, splices);
    return undefined;
  }
  if (system.valKind === "string") {
    insertIntoString(system, startTexts.join(""), endTexts.join(""), splices);
    return undefined;
  }
  if (system.valKind === "array") {
    insertIntoArray(system, startTexts.map(textBlock), endTexts.map(textBlock), splices);
    return undefined;
  }
  return refusal("unexpected_type", "system is neither a string nor an array of blocks");
}

// ---------------------------------------------------------------------------------------------
// OpenAI Chat Completions: a new message in `messages`, never an edit of one.
// ---------------------------------------------------------------------------------------------

function planChat(
  root: ScannedObject,
  appends: readonly AppendedText[],
  splices: ByteAppendSplice[],
): Refusal<AppendRefusalCode> | undefined {
  const before = textsAt(appends, "instructions_before").map(developerMessage);
  const after = textsAt(appends, "instructions_after").map(developerMessage);
  if (before.length === 0 && after.length === 0) return undefined;
  const messages = findTopMember(root, "messages");
  if (messages === undefined) return refusal("messages_absent", "the request has no messages member to insert a message into");
  if (messages.valKind !== "array" || messages.chatMessages === undefined) {
    return refusal("unexpected_type", "messages is not an array");
  }
  const chat = messages.chatMessages;
  if (chat.firstError !== undefined) return refusal(chat.firstError.code, chat.firstError.detail);

  if (chat.count === 0) {
    const all = [...before, ...after];
    if (all.length !== 0) pushSplice(splices, messages.valStart + 1, messages.valStartUtf16 + 1, all.join(","));
    return undefined;
  }
  if (chat.lastLeadingEndByte < 0) {
    const all = [...before, ...after];
    if (all.length !== 0) pushSplice(splices, messages.valStart + 1, messages.valStartUtf16 + 1, `${all.join(",")},`);
    return undefined;
  }
  if (before.length !== 0) pushSplice(splices, messages.valStart + 1, messages.valStartUtf16 + 1, `${before.join(",")},`);
  if (after.length !== 0) {
    pushSplice(splices, chat.lastLeadingEndByte, chat.lastLeadingEndUtf16, `,${after.join(",")}`);
  }
  return undefined;
}

// ---------------------------------------------------------------------------------------------
// OpenAI Responses: `instructions`, a string or absent. `input` is never touched.
// ---------------------------------------------------------------------------------------------

function planResponses(
  root: ScannedObject,
  appends: readonly AppendedText[],
  splices: ByteAppendSplice[],
): Refusal<AppendRefusalCode> | undefined {
  const start = textsAt(appends, "instructions_before").join("");
  const end = textsAt(appends, "instructions_after").join("");
  if (start.length === 0 && end.length === 0) return undefined;
  const instructions = findTopMember(root, "instructions");
  if (instructions === undefined) {
    addMemberSplice(root, `"instructions":${toJsonString(`${start}${end}`)}`, splices);
    return undefined;
  }
  if (instructions.valKind !== "string") {
    return refusal("unexpected_type", "instructions is not a string, and the lane does not convert a field's type");
  }
  insertIntoString(instructions, start, end, splices);
  return undefined;
}

// ---------------------------------------------------------------------------------------------
// Splices.
// ---------------------------------------------------------------------------------------------

function pushSplice(splices: ByteAppendSplice[], byteOffset: number, utf16Offset: number, text: string): void {
  if (!text.isWellFormed()) throw new LaneError("lane/encoding", "the forwarded text is not well formed");
  splices.push({
    byteOffset,
    utf16Offset,
    bytes: ENCODER.encode(text),
    utf16Length: text.length,
  });
}

/** Insert escaped text just inside the quotes of a string value: start after the opening quote, end before the closing one. */
function insertIntoString(member: ScannedMember, start: string, end: string, splices: ByteAppendSplice[]): void {
  if (start.length !== 0) pushSplice(splices, member.valStart + 1, member.valStartUtf16 + 1, escapeFragment(start));
  if (end.length !== 0) pushSplice(splices, member.valEnd - 1, member.valEndUtf16 - 1, escapeFragment(end));
}

/** Insert elements just inside an array: a start group after `[`, an end group before `]`, with the commas they need. */
function insertIntoArray(
  member: ScannedMember,
  before: readonly string[],
  after: readonly string[],
  splices: ByteAppendSplice[],
): void {
  if (before.length === 0 && after.length === 0) return;
  if (member.arrayEmpty === true) {
    pushSplice(splices, member.valStart + 1, member.valStartUtf16 + 1, [...before, ...after].join(","));
    return;
  }
  if (before.length !== 0) pushSplice(splices, member.valStart + 1, member.valStartUtf16 + 1, `${before.join(",")},`);
  if (after.length !== 0) pushSplice(splices, member.valEnd - 1, member.valEndUtf16 - 1, `,${after.join(",")}`);
}

/** Insert a member as the first member of an object. */
function addMemberSplice(object: ScannedObject, member: string, splices: ByteAppendSplice[]): void {
  const text = object.members.length === 0 ? member : `${member},`;
  pushSplice(splices, object.openPos + 1, object.openUtf16 + 1, text);
}

/** `{"type":"text","text":…}` — the block an Anthropic `system` array takes. */
export function textBlock(text: string): string {
  return `{"type":"text","text":${toJsonString(text)}}`;
}

/** `{"role":"developer","content":…}` — the message a Chat Completions `messages` array takes. */
export function developerMessage(text: string): string {
  return `{"role":"developer","content":${toJsonString(text)}}`;
}

function inlineArray(items: readonly string[]): string {
  return `[${items.join(",")}]`;
}

/** The inside of a JSON string literal: what `toJsonString` writes, without the quotes. */
export function escapeFragment(text: string): string {
  const quoted = toJsonString(text);
  return quoted.slice(1, -1);
}

// ---------------------------------------------------------------------------------------------
// Helpers & append validation.
// ---------------------------------------------------------------------------------------------

function textsAt(appends: readonly AppendedText[], position: Position): string[] {
  return appends.filter((append) => append.position === position).map((append) => append.text);
}

function findTopMember(object: ScannedObject, name: string): ScannedMember | undefined {
  for (const member of object.members) {
    if (member.name === name) return member;
  }
  return undefined;
}

/** Whether the appends are well formed for `protocol`, before any byte is looked at. */
export function checkAppends(protocol: LaneProtocol, appends: readonly AppendedText[]): Refusal<AppendRefusalCode> | undefined {
  if (!isLaneProtocol(protocol)) return refusal("unknown_protocol", "the protocol is not one of the lane's three");
  if (!Array.isArray(appends)) return refusal("append_shape", "the appends are not an array");
  for (const append of appends) {
    if (typeof append !== "object" || append === null) return refusal("append_shape", "an append is not an object");
    if (typeof append.templateId !== "string" || append.templateId.length === 0) {
      return refusal("append_shape", "an append has no template id");
    }
    if (!isPosition(append.position)) return refusal("append_shape", "an append names a position that does not exist");
    if (!isPositionForProtocol(protocol, append.position)) {
      return refusal("position_protocol", `the position ${append.position} is not one this protocol has`);
    }
    if (typeof append.text !== "string" || append.text.length === 0) return refusal("invalid_text", "an append has no text");
    if (!append.text.isWellFormed()) {
      return refusal("invalid_text", "an append's text holds a lone surrogate, which has no UTF-8 bytes");
    }
  }
  return undefined;
}
