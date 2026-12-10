/**
 * Gray's own request rewrites, as declared, replayable byte-level ops, followed by the relay's
 * template appends: `received + ops = forwarded`, byte for byte.
 *
 * The main lane already changes a request before it reaches an upstream (`@gray/protocol`'s
 * `Overlay`): the route's upstream model, an output cap Gray chose when the client wrote none, the
 * end-user identifiers it strips, the `models` fallback field, and Chat's `stream_options.
 * include_usage`. This module turns each of those into a `request.modified` event and applies them
 * with the same byte discipline as F: a single-pass UTF-8 structural scan finds member byte spans
 * without decoding untouched regions, splices values or removes a member and exactly one adjacent
 * comma on a byte piece table, and materializes the forwarded `Uint8Array` once without ever
 * re-serializing the rest of the body.
 *
 * **Order.** Gray's ops run first, in the order given; then F appends the relay's texts. That is the
 * gateway's order: admission and the attempt's overlay determine the request Gray will send, and
 * the relay's appends are a layer on top of it. The op paths and append positions are disjoint by
 * policy (`/model`, `/max_tokens`, `/stream_options`, `/stream`, `/store`, `/metadata/user_id`, ...
 * vs `system` and `messages`), so applying appends first would produce the same JSON value; the fixed order makes
 * the bytes and the event log deterministic anyway. `test/changes.test.ts` runs both orders.
 *
 * **What is not here.** A body with a duplicate member name anywhere is refused
 * (`duplicate_key`), not rewritten. The main lane re-serializes such a body (serde_json's last
 * wins, keys sorted) because a relay might read it differently; a byte patch cannot reproduce that
 * without the verifier reimplementing serde's collapse, and a `request.modified` event that carried
 * the merged value would carry the customer's content. F already refuses every duplicate it reads,
 * so the lane keeps the strict rule and the gateway must not run its re-serialization path. This is
 * a deliberate behaviour difference from the main lane, recorded in IMPLEMENTATION_NOTES.md.
 *
 * **Values.** A v1 op writes a string (the upstream model), a positive u32 (the output cap), a
 * boolean (`include_usage`, and a Codex route's Responses `stream: true` and `store: false`, D129),
 * or the one fixed object `{"include_usage":true}` when the whole `stream_options` member is created. None of these is customer content, so every event carries
 * `value` and the customer can replay; `value_sha256` exists in the event shape for a future op
 * whose value is too large or content-bearing, and the verifier refuses an event that has only the
 * digest because it cannot replay it.
 *
 * **The structural op.** `wrap_input_text /input` (gray-lane-rewrites-v3) carries no value at all: it replaces a
 * Responses `input` whose value is a JSON string token `S` with
 * `[{"type":"message","role":"user","content":[{"type":"input_text","text":S}]}]`, where `S` is the token exactly as
 * the client wrote it (its quotes and escapes kept). The receipt holds no prompt text and the replay is a splice of the
 * customer's own bytes. An `input` that is absent or not a string is refused (`not_found`, `not_a_string`).
 */
import { SERDE_MAX_DEPTH, toJsonString, type Json } from "@gray/json";
import { isModifiedValue, requestModifiedEvent, type RequestModifiedEvent } from "@gray/attest";
import {
  appendRecord,
  appendTemplates,
  checkAppends,
  planAppendSplices,
  type AppendRefusalCode,
  type AppendedText,
  type AppliedRecord,
} from "./append.ts";
import {
  materializePieces,
  scanStrictJsonObject,
  splicePieces,
  type BytePiece,
  type JsonValueKind,
  type ScannedMember,
  type ScannedObject,
} from "./json-bytes.ts";
import {
  GRAY_LANE_REWRITES_V1,
  WRAP_INPUT_TEXT_PATH,
  rewriteRuleFor,
  ruleAllowsValue,
  validateRewritePolicy,
  type LaneRewritePolicy,
  type RewriteRule,
} from "./policy.ts";
import { parseJsonPointer } from "./pointer.ts";
import { isLaneProtocol, type LaneProtocol } from "./protocol.ts";
import { LaneError, refusal, type Refusal } from "./refusal.ts";
import { textSha256Hex } from "./sha256.ts";
import { encodeUtf8 } from "./utf8.ts";

/** One byte-level op Gray applied to the request, before the relay's appends. */
export type GrayRewriteOp =
  | { readonly op: "set_member"; readonly path: string; readonly value: Json }
  | { readonly op: "insert_member"; readonly path: string; readonly value: Json }
  | { readonly op: "remove_member"; readonly path: string }
  | { readonly op: "wrap_input_text"; readonly path: string };

const ENCODER = new TextEncoder();

/** What `wrap_input_text` writes before and after the client's string token. */
const WRAP_INPUT_TEXT_OPEN_BYTES = ENCODER.encode('[{"type":"message","role":"user","content":[{"type":"input_text","text":');
const WRAP_INPUT_TEXT_CLOSE_BYTES = ENCODER.encode("}]}]");

/** What the host hands to `applyDeclaredChanges`. */
export interface ApplyChangesOptions {
  readonly grayOps: readonly GrayRewriteOp[];
  readonly appends: readonly AppendedText[];
  /** Defaults to the published `gray-lane-rewrites-v1`; a caller may name another published version. */
  readonly policy?: LaneRewritePolicy;
}

export interface ApplyChangesOk {
  readonly ok: true;
  /** The exact bytes to forward: Gray's ops applied to `received`, then F's appends. */
  readonly forwarded: Uint8Array;
  /** One `request.modified` event per op, in application order (the receipt wire shape). */
  readonly events: readonly RequestModifiedEvent[];
  /** F's records of the appends, in application order (for `relay_policy.applied`). */
  readonly applied: readonly AppliedRecord[];
}

export type ChangeRefusalCode =
  | AppendRefusalCode
  | "op_shape"
  | "policy"
  | "path"
  | "not_found"
  | "already_exists"
  | "duplicate_key"
  | "duplicate_op"
  | "not_a_string";

interface CheckedOp {
  readonly op: GrayRewriteOp;
  readonly tokens: readonly string[];
}

interface MemberOpsState {
  readonly ok: true;
  readonly root: ScannedObject;
  readonly pieces: BytePiece[];
  readonly events: readonly RequestModifiedEvent[];
  readonly grayTouchesTarget: boolean;
}

function appendTargetOf(protocol: LaneProtocol): string {
  if (protocol === "anthropic_messages") return "system";
  if (protocol === "open_ai_chat") return "messages";
  return "instructions";
}

/**
 * Apply Gray's declared ops and then the relay's appends. Every op is checked against `policy`
 * before a byte is read, so an op outside the published set never reaches a request. A refusal is a
 * value, never a throw: the host maps it to the lane's fixed error response.
 */
export function applyDeclaredChanges(
  received: Uint8Array,
  protocol: LaneProtocol,
  options: ApplyChangesOptions,
): ApplyChangesOk | Refusal<ChangeRefusalCode> {
  if (!isLaneProtocol(protocol)) return refusal("unknown_protocol", "the protocol is not one of the lane's three");
  if (options === null || typeof options !== "object") return refusal("op_shape", "the changes are not an object");
  if (!Array.isArray(options.grayOps)) return refusal("op_shape", "grayOps is not an array");
  let policy = GRAY_LANE_REWRITES_V1;
  if (options.policy !== undefined) {
    try {
      policy = validateRewritePolicy(options.policy);
    } catch {
      return refusal("policy", "the caller's lane rewrite policy is not a valid policy document");
    }
  }

  const wantsAppends = Array.isArray(options.appends) && options.appends.length > 0;
  const targetField = appendTargetOf(protocol);
  const state = runMemberOps(
    received,
    options.grayOps,
    (op) => rewriteRuleFor(policy, protocol, op),
    policy.id,
    wantsAppends ? protocol : undefined,
    targetField,
  );
  if (!state.ok) return state;

  const badAppends = checkAppends(protocol, options.appends);
  if (badAppends !== undefined) return badAppends;

  if (options.appends.length === 0) {
    return {
      ok: true,
      forwarded: materializePieces(state.pieces),
      events: state.events,
      applied: [],
    };
  }

  // Fast single-pass path: when no Gray op modified the protocol's append target (true under all
  // published policies), plan and splice the appends straight into the live piece table so large
  // bodies are scanned once and allocated once.
  if (!state.grayTouchesTarget) {
    const planned = planAppendSplices(state.root, protocol, options.appends);
    if (!planned.ok) return planned;
    let pieces = state.pieces;
    let shifted = 0;
    for (const splice of planned.splices) {
      const at = splice.byteOffset + shifted;
      pieces = splicePieces(pieces, at, at, splice.bytes);
      shifted += splice.bytes.length;
    }
    return {
      ok: true,
      forwarded: materializePieces(pieces),
      events: state.events,
      applied: options.appends.map(appendRecord),
    };
  }

  // Fallback for a custom policy whose op rewrote the append target itself.
  const changedBytes = materializePieces(state.pieces);
  const appended = appendTemplates(changedBytes, protocol, options.appends);
  if (!appended.ok) return appended;
  return { ok: true, forwarded: appended.forwarded, events: state.events, applied: appended.applied };
}

/**
 * Gray's member ops on a JSON body, in order: each op held to the rule `ruleFor` gives it before a byte is read, the
 * body strict JSON with no member name twice, each op a splice. `declaredIn` is the policy the events name. This is
 * the whole of `applyDeclaredChanges` before the appends, and of a standard API's JSON body under
 * gray-lane-rewrites-v2 (api-changes.ts).
 */
export function applyMemberOps(
  received: Uint8Array,
  ops: readonly GrayRewriteOp[],
  ruleFor: (op: GrayRewriteOp) => RewriteRule | undefined,
  declaredIn: string,
): { readonly ok: true; readonly bytes: Uint8Array; readonly events: readonly RequestModifiedEvent[] } | Refusal<ChangeRefusalCode> {
  const state = runMemberOps(received, ops, ruleFor, declaredIn, undefined, undefined);
  if (!state.ok) return state;
  return { ok: true, bytes: materializePieces(state.pieces), events: state.events };
}

/** The SHA-256 an event's `value_sha256` would carry: of the serialized value's UTF-8 bytes. */
export function changeValueSha256(value: Json): string {
  if (!isModifiedValue(value)) throw new LaneError("lane/value", "the value is not one a request.modified event may carry");
  return textSha256Hex(toJsonString(value));
}

// ---------------------------------------------------------------------------------------------
// Single-pass byte scan + piece-table execution.
// ---------------------------------------------------------------------------------------------

function runMemberOps(
  received: Uint8Array,
  ops: readonly GrayRewriteOp[],
  ruleFor: (op: GrayRewriteOp) => RewriteRule | undefined,
  declaredIn: string,
  appendProtocol: LaneProtocol | undefined,
  appendTarget: string | undefined,
): MemberOpsState | Refusal<ChangeRefusalCode> {
  const seen = new Set<string>();
  const checkedOps: CheckedOp[] = [];
  let trackChildObjects: Set<string> | undefined;
  let grayTouchesTarget = false;

  for (const op of ops) {
    const checked = checkOpShape(op);
    if (!checked.ok) return checked;
    const rule = ruleFor(op);
    if (rule === undefined) return refusal("policy", "the op is not in the lane rewrite policy for this protocol");
    const value = op.op === "remove_member" || op.op === "wrap_input_text" ? undefined : op.value;
    if (!ruleAllowsValue(rule, value)) return refusal("policy", "the op's value is not allowed by the lane rewrite policy");
    if (seen.has(op.path)) return refusal("duplicate_op", "two ops name the same path");
    seen.add(op.path);
    const tokens = checked.tokens;
    if (tokens.length === 2) {
      trackChildObjects ??= new Set<string>();
      trackChildObjects.add(tokens[0]!);
    }
    if (appendTarget !== undefined && tokens[0] === appendTarget) grayTouchesTarget = true;
    checkedOps.push({ op, tokens });
  }

  const trackAppends = appendProtocol !== undefined && !grayTouchesTarget;
  const scanned = scanStrictJsonObject(received, {
    maxDepth: SERDE_MAX_DEPTH,
    duplicateKeys: "all",
    ...(trackChildObjects === undefined ? {} : { trackChildObjects }),
    ...(trackAppends && appendProtocol === "anthropic_messages" ? { trackArrayMember: "system" } : {}),
    ...(trackAppends && appendProtocol === "open_ai_chat" ? { trackChatMessages: true } : {}),
  });
  if (!scanned.ok) return scanned;

  const root = scanned.root;
  let pieces: BytePiece[] = [{ src: received, start: 0, end: received.length }];
  const events: RequestModifiedEvent[] = [];

  for (const { op, tokens } of checkedOps) {
    const applied = applyOne(pieces, root, op, tokens);
    if (!applied.ok) return applied;
    pieces = applied.pieces;
    events.push(
      requestModifiedEvent({
        op: op.op,
        path: op.path,
        ...(op.op === "remove_member" || op.op === "wrap_input_text" ? {} : { value: op.value }),
        declaredIn,
      }) as unknown as RequestModifiedEvent,
    );
  }

  return { ok: true, root, pieces, events, grayTouchesTarget };
}

// ---------------------------------------------------------------------------------------------
// Op shape, then byte-level splices on the piece table.
// ---------------------------------------------------------------------------------------------

function checkOpShape(op: unknown): { readonly ok: true; readonly tokens: readonly string[] } | Refusal<ChangeRefusalCode> {
  if (op === null || typeof op !== "object") return refusal("op_shape", "an op is not an object");
  const candidate = op as { readonly op?: unknown; readonly path?: unknown; readonly value?: unknown };
  if (
    candidate.op !== "set_member" &&
    candidate.op !== "insert_member" &&
    candidate.op !== "remove_member" &&
    candidate.op !== "wrap_input_text"
  ) {
    return refusal("op_shape", "the op is not one of set_member, insert_member, remove_member, wrap_input_text");
  }
  if (typeof candidate.path !== "string") return refusal("op_shape", "the op has no path");
  const pointer = parseJsonPointer(candidate.path);
  if (!pointer.ok) return refusal("path", "the op path is not a JSON Pointer the lane accepts");
  if (candidate.op === "remove_member" || candidate.op === "wrap_input_text") {
    if (candidate.value !== undefined) return refusal("op_shape", `${candidate.op} carries no value`);
    return { ok: true, tokens: pointer.pointer.tokens };
  }
  if (candidate.value === undefined) return refusal("op_shape", "a set or insert op has no value");
  if (!isModifiedValue(candidate.value)) return refusal("op_shape", "the op value is not a scalar or a declared object a receipt may carry");
  return { ok: true, tokens: pointer.pointer.tokens };
}

function findMemberIndex(obj: ScannedObject, name: string): number {
  for (let i = 0; i < obj.members.length; i += 1) {
    if (obj.members[i]!.name === name) return i;
  }
  return -1;
}

function shiftMember(member: ScannedMember, delta: number): void {
  member.keyStart += delta;
  member.keyEnd += delta;
  member.valStart += delta;
  member.valEnd += delta;
  if (member.childObject !== undefined) shiftObject(member.childObject, delta);
  if (member.chatMessages !== undefined && member.chatMessages.lastLeadingEndByte >= 0) {
    member.chatMessages.lastLeadingEndByte += delta;
  }
}

function shiftObject(obj: ScannedObject, delta: number): void {
  obj.openPos += delta;
  obj.closePos += delta;
  for (const m of obj.members) shiftMember(m, delta);
}

function shiftMembersFrom(obj: ScannedObject, fromIndex: number, delta: number): void {
  for (let i = fromIndex; i < obj.members.length; i += 1) shiftMember(obj.members[i]!, delta);
  obj.closePos += delta;
}

function serializedKindOf(bytes: Uint8Array): JsonValueKind {
  const b = bytes[0];
  if (b === 0x7b) return "object";
  if (b === 0x5b) return "array";
  if (b === 0x22) return "string";
  return "other";
}

function parseSmallChildObject(bytes: Uint8Array, baseOffset: number): ScannedObject | undefined {
  if (bytes[0] !== 0x7b) return undefined;
  const scanned = scanStrictJsonObject(bytes, { maxDepth: SERDE_MAX_DEPTH, duplicateKeys: "all" });
  if (!scanned.ok) return undefined;
  shiftObject(scanned.root, baseOffset);
  return scanned.root;
}

/** Apply one op to `pieces` and keep `root`'s byte coordinates in sync. */
function applyOne(
  pieces: BytePiece[],
  root: ScannedObject,
  op: GrayRewriteOp,
  tokens: readonly string[],
): { readonly ok: true; readonly pieces: BytePiece[] } | Refusal<ChangeRefusalCode> {
  if (op.op === "wrap_input_text") return wrapInputText(pieces, root, op.path);

  const nested = tokens.length === 2;
  let parentIdx = -1;
  let parent: ScannedObject;
  if (!nested) {
    parent = root;
  } else {
    parentIdx = findMemberIndex(root, tokens[0]!);
    if (parentIdx < 0) return refusal("not_found", "the op's parent member does not exist");
    const parentMember = root.members[parentIdx]!;
    if (parentMember.valKind !== "object" || parentMember.childObject === undefined) {
      return refusal("not_found", "the op's parent member is not an object");
    }
    parent = parentMember.childObject;
  }

  const name = tokens[tokens.length - 1]!;
  const memberIdx = findMemberIndex(parent, name);

  if (op.op === "set_member") {
    if (memberIdx < 0) return refusal("not_found", "set_member names a member the body does not have");
    const serialized = serializeValueBytes(op.value);
    if (!serialized.ok) return serialized;
    const member = parent.members[memberIdx]!;
    const oldStart = member.valStart;
    const oldEnd = member.valEnd;
    const nextPieces = splicePieces(pieces, oldStart, oldEnd, serialized.bytes);
    const delta = serialized.bytes.length - (oldEnd - oldStart);
    member.valEnd = oldStart + serialized.bytes.length;
    member.valKind = serializedKindOf(serialized.bytes);
    member.childObject = !nested ? parseSmallChildObject(serialized.bytes, oldStart) : undefined;
    member.arrayEmpty = undefined;
    member.chatMessages = undefined;
    shiftMembersFrom(parent, memberIdx + 1, delta);
    if (nested) {
      root.members[parentIdx]!.valEnd += delta;
      shiftMembersFrom(root, parentIdx + 1, delta);
    }
    return { ok: true, pieces: nextPieces };
  }

  if (op.op === "insert_member") {
    if (memberIdx >= 0) return refusal("already_exists", "insert_member names a member the body already has");
    const serialized = serializeValueBytes(op.value);
    if (!serialized.ok) return serialized;
    const keyEncoded = encodeUtf8(`${toJsonString(name)}:`);
    if (!keyEncoded.ok) return keyEncoded;

    const empty = parent.members.length === 0;
    const insPos = empty ? parent.openPos + 1 : parent.closePos;
    const prefixLen = empty ? 0 : 1; // leading ',' when non-empty
    const insertedBytes = new Uint8Array(prefixLen + keyEncoded.bytes.length + serialized.bytes.length);
    if (!empty) insertedBytes[0] = 0x2c; // ','
    insertedBytes.set(keyEncoded.bytes, prefixLen);
    insertedBytes.set(serialized.bytes, prefixLen + keyEncoded.bytes.length);

    const nextPieces = splicePieces(pieces, insPos, insPos, insertedBytes);
    const keyStart = insPos + prefixLen;
    const valStart = keyStart + keyEncoded.bytes.length;
    const valEnd = insPos + insertedBytes.length;
    const newMember: ScannedMember = {
      name,
      keyStart,
      keyEnd: valStart - 1,
      valStart,
      valEnd,
      valStartUtf16: 0,
      valEndUtf16: 0,
      valKind: serializedKindOf(serialized.bytes),
      ...(!nested ? { childObject: parseSmallChildObject(serialized.bytes, valStart) } : {}),
    };
    parent.members.push(newMember);
    parent.closePos += insertedBytes.length;
    if (nested) {
      root.members[parentIdx]!.valEnd += insertedBytes.length;
      shiftMembersFrom(root, parentIdx + 1, insertedBytes.length);
    }
    return { ok: true, pieces: nextPieces };
  }

  // remove_member
  if (memberIdx < 0) return refusal("not_found", "remove_member names a member the body does not have");
  let nextPieces = removeMemberAt(pieces, parent, memberIdx, nested ? root : undefined, parentIdx);
  if (nested && parent.members.length === 0) {
    // A nested removal that empties its parent removes the parent too, exactly as the main lane's
    // `without_end_user_ids` drops an Anthropic `metadata` that held only `user_id`.
    nextPieces = removeMemberAt(nextPieces, root, parentIdx, undefined, -1);
  }
  return { ok: true, pieces: nextPieces };
}

/**
 * Remove `obj.members[idx]` and exactly one adjacent comma. With a following member that is the
 * comma and whitespace after the value (the next member's key stays); otherwise the comma and
 * whitespace before the key. The only member leaves its surrounding whitespace inside the braces.
 */
function removeMemberAt(
  pieces: BytePiece[],
  obj: ScannedObject,
  idx: number,
  outerRoot: ScannedObject | undefined,
  outerParentIdx: number,
): BytePiece[] {
  const member = obj.members[idx]!;
  let delStart: number;
  let delEnd: number;
  if (idx + 1 < obj.members.length) {
    delStart = member.keyStart;
    delEnd = obj.members[idx + 1]!.keyStart;
  } else if (idx > 0) {
    delStart = obj.members[idx - 1]!.valEnd;
    delEnd = member.valEnd;
  } else {
    delStart = member.keyStart;
    delEnd = member.valEnd;
  }
  const nextPieces = splicePieces(pieces, delStart, delEnd);
  const delta = -(delEnd - delStart);
  obj.members.splice(idx, 1);
  shiftMembersFrom(obj, idx, delta);
  if (outerRoot !== undefined) {
    outerRoot.members[outerParentIdx]!.valEnd += delta;
    shiftMembersFrom(outerRoot, outerParentIdx + 1, delta);
  }
  return nextPieces;
}

/**
 * `wrap_input_text`: the top-level `input`'s string token, kept byte for byte, inside the one user message it means
 * (@gray/protocol reads a string `input` as that message). Any other path, an absent `input` or one that is not a
 * string is refused, so the op never re-wraps a list.
 */
function wrapInputText(
  pieces: BytePiece[],
  root: ScannedObject,
  path: string,
): { readonly ok: true; readonly pieces: BytePiece[] } | Refusal<ChangeRefusalCode> {
  if (path !== WRAP_INPUT_TEXT_PATH) return refusal("path", `wrap_input_text is defined on ${WRAP_INPUT_TEXT_PATH} alone`);
  const idx = findMemberIndex(root, "input");
  if (idx < 0) return refusal("not_found", "wrap_input_text names an input the body does not have");
  const member = root.members[idx]!;
  if (member.valKind !== "string") return refusal("not_a_string", "wrap_input_text needs input to be a JSON string");
  let nextPieces = splicePieces(pieces, member.valStart, member.valStart, WRAP_INPUT_TEXT_OPEN_BYTES);
  nextPieces = splicePieces(
    nextPieces,
    member.valEnd + WRAP_INPUT_TEXT_OPEN_BYTES.length,
    member.valEnd + WRAP_INPUT_TEXT_OPEN_BYTES.length,
    WRAP_INPUT_TEXT_CLOSE_BYTES,
  );
  const delta = WRAP_INPUT_TEXT_OPEN_BYTES.length + WRAP_INPUT_TEXT_CLOSE_BYTES.length;
  member.valEnd += delta;
  member.valKind = "array";
  member.childObject = undefined;
  shiftMembersFrom(root, idx + 1, delta);
  return { ok: true, pieces: nextPieces };
}

function serializeValueBytes(value: Json): { readonly ok: true; readonly bytes: Uint8Array } | Refusal<ChangeRefusalCode> {
  if (!isModifiedValue(value)) return refusal("op_shape", "the value cannot be written as JSON");
  let text: string;
  try {
    text = toJsonString(value);
  } catch {
    return refusal("op_shape", "the value cannot be written as JSON");
  }
  return encodeUtf8(text);
}
