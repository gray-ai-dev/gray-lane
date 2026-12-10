/**
 * Single-pass, zero-full-parse UTF-8 byte-level strict RFC 8259 JSON scanner and piece-table splicer.
 *
 * Validates strict UTF-8 (refusing a leading BOM and invalid sequences, matching
 * `TextDecoder("utf-8", { fatal: true, ignoreBOM: true })`), enforces strict RFC 8259 JSON grammar
 * (refusing comments, trailing commas, single quotes, unquoted keys, leading zeros, unescaped
 * control characters, bad `\uXXXX` escapes, trailing garbage, and excessive nesting depth), checks
 * duplicate keys with decoded escapes, and records byte (and UTF-16 code-unit) spans for only the
 * structural members the lane needs to splice — never decoding untouched string values such as
 * multi-megabyte base64 media blobs.
 */
import { refusal, type Refusal } from "./refusal.ts";

const DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** Lookup table: 1 for ASCII bytes valid unescaped inside a JSON string (`0x20..0x7f` except `"` and `\`). */
const PLAIN_STRING_BYTE = new Uint8Array(256);
for (let i = 0x20; i < 0x80; i += 1) {
  if (i !== 0x22 && i !== 0x5c) PLAIN_STRING_BYTE[i] = 1;
}

/** Lookup table: 0..15 for ASCII hex digits, -1 otherwise. */
const HEX_DIGIT = new Int8Array(256).fill(-1);
for (let i = 0x30; i <= 0x39; i += 1) HEX_DIGIT[i] = i - 0x30;
for (let i = 0x61; i <= 0x66; i += 1) HEX_DIGIT[i] = i - 0x61 + 10;
for (let i = 0x41; i <= 0x46; i += 1) HEX_DIGIT[i] = i - 0x41 + 10;

export type JsonValueKind = "object" | "array" | "string" | "other";

export interface ScannedChatMessages {
  readonly count: number;
  lastLeadingEndByte: number;
  lastLeadingEndUtf16: number;
  readonly firstError?: { readonly code: "unexpected_type" | "duplicate_key"; readonly detail: string };
}

export interface ScannedMember {
  readonly name: string;
  keyStart: number;
  keyEnd: number;
  valStart: number;
  valEnd: number;
  valStartUtf16: number;
  valEndUtf16: number;
  valKind: JsonValueKind;
  childObject?: ScannedObject;
  arrayEmpty?: boolean;
  chatMessages?: ScannedChatMessages;
}

export interface ScannedObject {
  openPos: number;
  openUtf16: number;
  closePos: number;
  closeUtf16: number;
  members: ScannedMember[];
}

export type ScanJsonRefusalCode = "bom" | "invalid_utf8" | "invalid_json" | "not_an_object" | "duplicate_key";

export interface ScanJsonOptions {
  /** Maximum container nesting depth (1-based; e.g. `SERDE_MAX_DEPTH = 127`). */
  readonly maxDepth: number;
  /**
   * `"all"`: reject duplicate member names in every object at any depth (`applyMemberOps`).
   * `"top_only"`: reject duplicate member names in the top-level object (and in Chat `messages`
   * elements when `trackChatMessages` is true) (`appendTemplates`, VERIFY.md L-2).
   */
  readonly duplicateKeys: "all" | "top_only";
  /** Top-level member names whose object children should have their member spans recorded (depth 2). */
  readonly trackChildObjects?: ReadonlySet<string>;
  /** Top-level member name whose array emptiness should be recorded (Anthropic `system`). */
  readonly trackArrayMember?: string;
  /** When true, inspect top-level `"messages"` array elements for Chat Completions leading roles. */
  readonly trackChatMessages?: boolean;
}

export type ScanJsonResult = { readonly ok: true; readonly root: ScannedObject } | Refusal<ScanJsonRefusalCode>;

/** Maximum raw byte length of a JSON string token that can decode to `"system"` (6) or `"developer"` (9): `2 + 9 * 6`. */
const MAX_ROLE_TOKEN_BYTES = 56;

const FRAME_OBJECT = 1;
const FRAME_ARRAY = 2;

interface ObjectFrame {
  readonly kind: typeof FRAME_OBJECT;
  readonly openPos: number;
  readonly openUtf16: number;
  readonly checkDuplicates: boolean;
  k0: string | undefined;
  k1: string | undefined;
  k2: string | undefined;
  keySet: Set<string> | undefined;
  readonly recordMembers: ScannedMember[] | undefined;
  curName: string | undefined;
  curKeyStart: number;
  curKeyEnd: number;
  readonly isChatMsgObj: boolean;
  chatRole: string | undefined;
  chatDupFound: boolean;
}

interface ArrayFrame {
  readonly kind: typeof FRAME_ARRAY;
  readonly openPos: number;
  readonly openUtf16: number;
  count: number;
  readonly isChatMessages: boolean;
  chatLeadingActive: boolean;
  chatLastLeadingEndByte: number;
  chatLastLeadingEndUtf16: number;
  chatFirstError: { readonly code: "unexpected_type" | "duplicate_key"; readonly detail: string } | undefined;
}

type Frame = ObjectFrame | ArrayFrame;

/** Whether `bytes` begins with the 3-byte UTF-8 BOM `0xEF 0xBB 0xBF`. */
function startsWithBom(bytes: Uint8Array): boolean {
  return bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
}

/** Validate `bytes[start..bytes.length)` as strict RFC 3629 / WHATWG UTF-8. */
export function isValidUtf8From(bytes: Uint8Array, start = 0): boolean {
  const len = bytes.length;
  let pos = start;
  while (pos < len) {
    const b0 = bytes[pos]!;
    if (b0 < 0x80) {
      pos += 1;
      continue;
    }
    if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (pos + 1 >= len) return false;
      const b1 = bytes[pos + 1]!;
      if ((b1 & 0xc0) !== 0x80) return false;
      pos += 2;
      continue;
    }
    if (b0 === 0xe0) {
      if (pos + 2 >= len) return false;
      const b1 = bytes[pos + 1]!;
      const b2 = bytes[pos + 2]!;
      if (b1 < 0xa0 || b1 > 0xbf || (b2 & 0xc0) !== 0x80) return false;
      pos += 3;
      continue;
    }
    if ((b0 >= 0xe1 && b0 <= 0xec) || b0 === 0xee || b0 === 0xef) {
      if (pos + 2 >= len) return false;
      const b1 = bytes[pos + 1]!;
      const b2 = bytes[pos + 2]!;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) return false;
      pos += 3;
      continue;
    }
    if (b0 === 0xed) {
      if (pos + 2 >= len) return false;
      const b1 = bytes[pos + 1]!;
      const b2 = bytes[pos + 2]!;
      if (b1 < 0x80 || b1 > 0x9f || (b2 & 0xc0) !== 0x80) return false;
      pos += 3;
      continue;
    }
    if (b0 === 0xf0) {
      if (pos + 3 >= len) return false;
      const b1 = bytes[pos + 1]!;
      const b2 = bytes[pos + 2]!;
      const b3 = bytes[pos + 3]!;
      if (b1 < 0x90 || b1 > 0xbf || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) return false;
      pos += 4;
      continue;
    }
    if (b0 >= 0xf1 && b0 <= 0xf3) {
      if (pos + 3 >= len) return false;
      const b1 = bytes[pos + 1]!;
      const b2 = bytes[pos + 2]!;
      const b3 = bytes[pos + 3]!;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) return false;
      pos += 4;
      continue;
    }
    if (b0 === 0xf4) {
      if (pos + 3 >= len) return false;
      const b1 = bytes[pos + 1]!;
      const b2 = bytes[pos + 2]!;
      const b3 = bytes[pos + 3]!;
      if (b1 < 0x80 || b1 > 0x8f || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) return false;
      pos += 4;
      continue;
    }
    return false;
  }
  return true;
}

function hexDigit(byte: number): number {
  return HEX_DIGIT[byte]!;
}

/** Decode an already-validated JSON string token `bytes[start..end)` (including quotes). */
function decodeJsonString(bytes: Uint8Array, start: number, end: number, hasEscape: boolean): string {
  const innerStart = start + 1;
  const innerEnd = end - 1;
  if (!hasEscape) return DECODER.decode(bytes.subarray(innerStart, innerEnd));
  let out = "";
  let chunkStart = innerStart;
  let i = innerStart;
  while (i < innerEnd) {
    if (bytes[i] !== 0x5c) {
      i += 1;
      continue;
    }
    if (i > chunkStart) out += DECODER.decode(bytes.subarray(chunkStart, i));
    const esc = bytes[i + 1]!;
    switch (esc) {
      case 0x22:
        out += '"';
        i += 2;
        break;
      case 0x5c:
        out += "\\";
        i += 2;
        break;
      case 0x2f:
        out += "/";
        i += 2;
        break;
      case 0x62:
        out += "\b";
        i += 2;
        break;
      case 0x66:
        out += "\f";
        i += 2;
        break;
      case 0x6e:
        out += "\n";
        i += 2;
        break;
      case 0x72:
        out += "\r";
        i += 2;
        break;
      case 0x74:
        out += "\t";
        i += 2;
        break;
      case 0x75: {
        const code =
          (hexDigit(bytes[i + 2]!) << 12) |
          (hexDigit(bytes[i + 3]!) << 8) |
          (hexDigit(bytes[i + 4]!) << 4) |
          hexDigit(bytes[i + 5]!);
        out += String.fromCharCode(code);
        i += 6;
        break;
      }
      default:
        // Unreachable after string validation.
        i += 2;
        break;
    }
    chunkStart = i;
  }
  if (chunkStart < innerEnd) out += DECODER.decode(bytes.subarray(chunkStart, innerEnd));
  return out;
}

/** Record a decoded key into an `ObjectFrame`; returns `true` if the key is a duplicate. */
function recordKey(frame: ObjectFrame, name: string): boolean {
  if (frame.keySet !== undefined) {
    if (frame.keySet.has(name)) return true;
    frame.keySet.add(name);
    return false;
  }
  if (frame.k0 === undefined) {
    frame.k0 = name;
    return false;
  }
  if (name === frame.k0) return true;
  if (frame.k1 === undefined) {
    frame.k1 = name;
    return false;
  }
  if (name === frame.k1) return true;
  if (frame.k2 === undefined) {
    frame.k2 = name;
    return false;
  }
  if (name === frame.k2) return true;
  const set = new Set<string>();
  set.add(frame.k0);
  set.add(frame.k1);
  set.add(frame.k2);
  set.add(name);
  frame.keySet = set;
  return false;
}

/**
 * Scan `bytes` in a single iterative pass, validating strict UTF-8 and strict RFC 8259 JSON, and
 * returning structural byte/UTF-16 spans for the root object and any requested nested targets.
 */
export function scanStrictJsonObject(bytes: Uint8Array, options: ScanJsonOptions): ScanJsonResult {
  if (!(bytes instanceof Uint8Array)) return refusal("invalid_utf8", "the body is not a byte array");
  if (startsWithBom(bytes)) return refusal("bom", "the body starts with a byte order mark");

  const len = bytes.length;
  const maxDepth = options.maxDepth;
  const checkAllDups = options.duplicateKeys === "all";
  const trackChildObjects = options.trackChildObjects;
  const trackArrayMember = options.trackArrayMember;
  const trackChatMessages = options.trackChatMessages === true;

  let pos = 0;
  /** `utf16Pos = bytePos - utf16Shrink`: zero cost on ASCII, exact UTF-16 code-unit offset everywhere. */
  let utf16Shrink = 0;
  let globalDupFound = false;
  let rootKind: JsonValueKind | undefined;
  let rootObject: ScannedObject | undefined;

  const stack: Frame[] = [];

  const failJson = (detail: string): Refusal<ScanJsonRefusalCode> => {
    // Preserve strict precedence: any invalid UTF-8 anywhere in the buffer reports `invalid_utf8`
    // before `invalid_json`, matching a prior full-buffer `TextDecoder(..., { fatal: true })`.
    if (!isValidUtf8From(bytes, pos)) return refusal("invalid_utf8", "the body is not valid UTF-8");
    return refusal("invalid_json", detail);
  };

  /** Advance `pos` past RFC 8259 whitespace (`0x20`, `0x09`, `0x0a`, `0x0d`). */
  const skipWs = (): void => {
    while (pos < len) {
      const b = bytes[pos]!;
      if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) pos += 1;
      else break;
    }
  };

  /**
   * Scan a JSON string starting at `bytes[pos] === 0x22`, advancing `pos` past the closing `"`.
   * Returns `0` (plain, no escapes), `1` (valid, has escapes), `-1` (`invalid_json`), or `-2` (`invalid_utf8`).
   */
  const scanString = (): number => {
    pos += 1; // skip opening '"'
    let hasEscape = 0;
    while (pos < len) {
      // Fast tight loop over plain ASCII runs (e.g. multi-megabyte base64 blobs): zero allocations.
      while (pos < len && PLAIN_STRING_BYTE[bytes[pos]!] === 1) pos += 1;
      if (pos >= len) return -1;
      const b0 = bytes[pos]!;
      if (b0 === 0x22) {
        pos += 1;
        return hasEscape;
      }
      if (b0 === 0x5c) {
        hasEscape = 1;
        pos += 1;
        if (pos >= len) return -1;
        const esc = bytes[pos]!;
        if (
          esc === 0x22 ||
          esc === 0x5c ||
          esc === 0x2f ||
          esc === 0x62 ||
          esc === 0x66 ||
          esc === 0x6e ||
          esc === 0x72 ||
          esc === 0x74
        ) {
          pos += 1;
          continue;
        }
        if (esc === 0x75) {
          if (pos + 4 >= len) return -1;
          if (
            HEX_DIGIT[bytes[pos + 1]!]! < 0 ||
            HEX_DIGIT[bytes[pos + 2]!]! < 0 ||
            HEX_DIGIT[bytes[pos + 3]!]! < 0 ||
            HEX_DIGIT[bytes[pos + 4]!]! < 0
          ) {
            return -1;
          }
          pos += 5;
          continue;
        }
        return -1;
      }
      if (b0 < 0x20) {
        // Unescaped C0 control byte (0x00..0x1f).
        return -1;
      }
      // Strict multi-byte UTF-8 sequence inside string.
      if (b0 >= 0xc2 && b0 <= 0xdf) {
        if (pos + 1 >= len || (bytes[pos + 1]! & 0xc0) !== 0x80) return -2;
        pos += 2;
        utf16Shrink += 1;
        continue;
      }
      if (b0 === 0xe0) {
        if (pos + 2 >= len) return -2;
        const b1 = bytes[pos + 1]!;
        if (b1 < 0xa0 || b1 > 0xbf || (bytes[pos + 2]! & 0xc0) !== 0x80) return -2;
        pos += 3;
        utf16Shrink += 2;
        continue;
      }
      if ((b0 >= 0xe1 && b0 <= 0xec) || b0 === 0xee || b0 === 0xef) {
        if (pos + 2 >= len || (bytes[pos + 1]! & 0xc0) !== 0x80 || (bytes[pos + 2]! & 0xc0) !== 0x80) return -2;
        pos += 3;
        utf16Shrink += 2;
        continue;
      }
      if (b0 === 0xed) {
        if (pos + 2 >= len) return -2;
        const b1 = bytes[pos + 1]!;
        if (b1 < 0x80 || b1 > 0x9f || (bytes[pos + 2]! & 0xc0) !== 0x80) return -2;
        pos += 3;
        utf16Shrink += 2;
        continue;
      }
      if (b0 === 0xf0) {
        if (pos + 3 >= len) return -2;
        const b1 = bytes[pos + 1]!;
        if (b1 < 0x90 || b1 > 0xbf || (bytes[pos + 2]! & 0xc0) !== 0x80 || (bytes[pos + 3]! & 0xc0) !== 0x80) return -2;
        pos += 4;
        utf16Shrink += 2;
        continue;
      }
      if (b0 >= 0xf1 && b0 <= 0xf3) {
        if (
          pos + 3 >= len ||
          (bytes[pos + 1]! & 0xc0) !== 0x80 ||
          (bytes[pos + 2]! & 0xc0) !== 0x80 ||
          (bytes[pos + 3]! & 0xc0) !== 0x80
        ) {
          return -2;
        }
        pos += 4;
        utf16Shrink += 2;
        continue;
      }
      if (b0 === 0xf4) {
        if (pos + 3 >= len) return -2;
        const b1 = bytes[pos + 1]!;
        if (b1 < 0x80 || b1 > 0x8f || (bytes[pos + 2]! & 0xc0) !== 0x80 || (bytes[pos + 3]! & 0xc0) !== 0x80) return -2;
        pos += 4;
        utf16Shrink += 2;
        continue;
      }
      return -2;
    }
    return -1; // unterminated string
  };

  /** Scan a strict RFC 8259 JSON number starting at `pos`. Returns `true` if valid. */
  const scanNumber = (): boolean => {
    if (pos < len && bytes[pos] === 0x2d) pos += 1; // '-'
    if (pos >= len) return false;
    const first = bytes[pos]!;
    if (first === 0x30) {
      pos += 1;
      if (pos < len) {
        const next = bytes[pos]!;
        if (next >= 0x30 && next <= 0x39) return false; // leading zero
      }
    } else if (first >= 0x31 && first <= 0x39) {
      pos += 1;
      while (pos < len) {
        const d = bytes[pos]!;
        if (d >= 0x30 && d <= 0x39) pos += 1;
        else break;
      }
    } else {
      return false;
    }
    if (pos < len && bytes[pos] === 0x2e) {
      pos += 1;
      if (pos >= len) return false;
      const frac0 = bytes[pos]!;
      if (frac0 < 0x30 || frac0 > 0x39) return false;
      pos += 1;
      while (pos < len) {
        const d = bytes[pos]!;
        if (d >= 0x30 && d <= 0x39) pos += 1;
        else break;
      }
    }
    if (pos < len && (bytes[pos] === 0x65 || bytes[pos] === 0x45)) {
      pos += 1;
      if (pos < len && (bytes[pos] === 0x2b || bytes[pos] === 0x2d)) pos += 1;
      if (pos >= len) return false;
      const exp0 = bytes[pos]!;
      if (exp0 < 0x30 || exp0 > 0x39) return false;
      pos += 1;
      while (pos < len) {
        const d = bytes[pos]!;
        if (d >= 0x30 && d <= 0x39) pos += 1;
        else break;
      }
    }
    return true;
  };

  /** Read an object member key and its `:` separator into `frame`. */
  const readObjectKey = (frame: ObjectFrame): Refusal<ScanJsonRefusalCode> | undefined => {
    if (pos >= len || bytes[pos] !== 0x22) {
      return failJson("the body is not strict JSON (expected a quoted member name)");
    }
    const keyStart = pos;
    const strRes = scanString();
    if (strRes === -2) return refusal("invalid_utf8", "the body is not valid UTF-8");
    if (strRes < 0) return failJson("the body is not strict JSON (invalid member name string)");
    const keyEnd = pos;

    const needDecode =
      frame.recordMembers !== undefined ||
      frame.isChatMsgObj ||
      (frame.checkDuplicates && !globalDupFound);
    if (needDecode) {
      const name = decodeJsonString(bytes, keyStart, keyEnd, strRes === 1);
      frame.curName = name;
      frame.curKeyStart = keyStart;
      frame.curKeyEnd = keyEnd;
      if (frame.checkDuplicates) {
        if (recordKey(frame, name)) {
          if (frame.isChatMsgObj && !checkAllDups) frame.chatDupFound = true;
          else globalDupFound = true;
        }
      }
    } else {
      frame.curName = undefined;
    }

    skipWs();
    if (pos >= len || bytes[pos] !== 0x3a) {
      return failJson("the body is not strict JSON (expected colon after member name)");
    }
    pos += 1;
    return undefined;
  };

  /** Record a completed value (scalar or container) into its enclosing frame or root. */
  const recordCompletedValue = (
    valKind: JsonValueKind,
    valStart: number,
    valStartUtf16: number,
    valEnd: number,
    valEndUtf16: number,
    closedFrame?: Frame,
  ): void => {
    if (stack.length === 0) {
      rootKind = valKind;
      if (valKind === "object" && closedFrame !== undefined && closedFrame.kind === FRAME_OBJECT) {
        rootObject = {
          openPos: closedFrame.openPos,
          openUtf16: closedFrame.openUtf16,
          closePos: valEnd - 1,
          closeUtf16: valEndUtf16 - 1,
          members: closedFrame.recordMembers ?? [],
        };
      }
      return;
    }
    const parent = stack[stack.length - 1]!;
    if (parent.kind === FRAME_OBJECT) {
      if (parent.recordMembers !== undefined) {
        const member: ScannedMember = {
          name: parent.curName!,
          keyStart: parent.curKeyStart,
          keyEnd: parent.curKeyEnd,
          valStart,
          valEnd,
          valStartUtf16,
          valEndUtf16,
          valKind,
        };
        if (valKind === "object" && closedFrame !== undefined && closedFrame.kind === FRAME_OBJECT && closedFrame.recordMembers !== undefined) {
          member.childObject = {
            openPos: closedFrame.openPos,
            openUtf16: closedFrame.openUtf16,
            closePos: valEnd - 1,
            closeUtf16: valEndUtf16 - 1,
            members: closedFrame.recordMembers,
          };
        } else if (stack.length === 1 && valKind === "array" && closedFrame !== undefined && closedFrame.kind === FRAME_ARRAY) {
          if (trackArrayMember !== undefined && parent.curName === trackArrayMember) {
            member.arrayEmpty = closedFrame.count === 0;
          }
          if (closedFrame.isChatMessages) {
            member.chatMessages = {
              count: closedFrame.count,
              lastLeadingEndByte: closedFrame.chatLastLeadingEndByte,
              lastLeadingEndUtf16: closedFrame.chatLastLeadingEndUtf16,
              ...(closedFrame.chatFirstError === undefined ? {} : { firstError: closedFrame.chatFirstError }),
            };
          }
        }
        parent.recordMembers.push(member);
      }
      return;
    }
    // Parent is an array.
    parent.count += 1;
    if (parent.isChatMessages) {
      if (valKind !== "object" || closedFrame === undefined || closedFrame.kind !== FRAME_OBJECT) {
        parent.chatFirstError ??= { code: "unexpected_type", detail: "a messages element is not an object" };
        parent.chatLeadingActive = false;
      } else {
        if (closedFrame.chatDupFound) {
          parent.chatFirstError ??= {
            code: "duplicate_key",
            detail: "a messages element holds a member name twice, so its role is not determined",
          };
        }
        if (parent.chatLeadingActive) {
          if (closedFrame.chatRole === "system" || closedFrame.chatRole === "developer") {
            parent.chatLastLeadingEndByte = valEnd;
            parent.chatLastLeadingEndUtf16 = valEndUtf16;
          } else {
            parent.chatLeadingActive = false;
          }
        }
      }
    }
  };

  // Iterative main loop: expect a value, then unwind completed containers.
  scanLoop: for (;;) {
    skipWs();
    if (pos >= len) return failJson("the body is not strict JSON (unexpected end of input)");

    const b = bytes[pos]!;
    const valStart = pos;
    const valStartUtf16 = pos - utf16Shrink;
    let valKind: JsonValueKind;
    let closedFrame: Frame | undefined;

    if (b === 0x7b) {
      // '{'
      const parent = stack.length > 0 ? stack[stack.length - 1] : undefined;
      const isRoot = stack.length === 0;
      const isTrackedChild =
        stack.length === 1 &&
        parent !== undefined &&
        parent.kind === FRAME_OBJECT &&
        trackChildObjects !== undefined &&
        parent.curName !== undefined &&
        trackChildObjects.has(parent.curName);
      const isChatMsgObj = parent !== undefined && parent.kind === FRAME_ARRAY && parent.isChatMessages;
      const frame: ObjectFrame = {
        kind: FRAME_OBJECT,
        openPos: valStart,
        openUtf16: valStartUtf16,
        checkDuplicates: isRoot || checkAllDups || isChatMsgObj,
        k0: undefined,
        k1: undefined,
        k2: undefined,
        keySet: undefined,
        recordMembers: isRoot || isTrackedChild ? [] : undefined,
        curName: undefined,
        curKeyStart: 0,
        curKeyEnd: 0,
        isChatMsgObj,
        chatRole: undefined,
        chatDupFound: false,
      };
      stack.push(frame);
      if (stack.length > maxDepth) return failJson("the body is not strict JSON (nesting depth exceeded)");
      pos += 1;
      skipWs();
      if (pos < len && bytes[pos] === 0x7d) {
        // Empty object '{}'
        pos += 1;
        stack.pop();
        valKind = "object";
        closedFrame = frame;
      } else {
        const keyErr = readObjectKey(frame);
        if (keyErr !== undefined) return keyErr;
        continue scanLoop;
      }
    } else if (b === 0x5b) {
      // '['
      const parent = stack.length > 0 ? stack[stack.length - 1] : undefined;
      const isChatMessages =
        stack.length === 1 &&
        parent !== undefined &&
        parent.kind === FRAME_OBJECT &&
        trackChatMessages &&
        parent.curName === "messages";
      const frame: ArrayFrame = {
        kind: FRAME_ARRAY,
        openPos: valStart,
        openUtf16: valStartUtf16,
        count: 0,
        isChatMessages,
        chatLeadingActive: isChatMessages,
        chatLastLeadingEndByte: -1,
        chatLastLeadingEndUtf16: -1,
        chatFirstError: undefined,
      };
      stack.push(frame);
      if (stack.length > maxDepth) return failJson("the body is not strict JSON (nesting depth exceeded)");
      pos += 1;
      skipWs();
      if (pos < len && bytes[pos] === 0x5d) {
        // Empty array '[]'
        pos += 1;
        stack.pop();
        valKind = "array";
        closedFrame = frame;
      } else {
        continue scanLoop;
      }
    } else if (b === 0x22) {
      // '"'
      const strRes = scanString();
      if (strRes === -2) return refusal("invalid_utf8", "the body is not valid UTF-8");
      if (strRes < 0) return failJson("the body is not strict JSON (invalid string literal)");
      valKind = "string";
      const parent = stack.length > 0 ? stack[stack.length - 1] : undefined;
      if (parent !== undefined && parent.kind === FRAME_OBJECT && parent.isChatMsgObj && parent.curName === "role") {
        const arrFrame = stack[stack.length - 2];
        if (
          arrFrame !== undefined &&
          arrFrame.kind === FRAME_ARRAY &&
          arrFrame.chatLeadingActive &&
          pos - valStart <= MAX_ROLE_TOKEN_BYTES
        ) {
          parent.chatRole = decodeJsonString(bytes, valStart, pos, strRes === 1);
        }
      }
    } else if (b === 0x2d || (b >= 0x30 && b <= 0x39)) {
      if (!scanNumber()) return failJson("the body is not strict JSON (invalid number literal)");
      valKind = "other";
    } else if (b === 0x74) {
      // 'true'
      if (pos + 4 > len || bytes[pos + 1] !== 0x72 || bytes[pos + 2] !== 0x75 || bytes[pos + 3] !== 0x65) {
        return failJson("the body is not strict JSON (invalid literal)");
      }
      pos += 4;
      valKind = "other";
    } else if (b === 0x66) {
      // 'false'
      if (
        pos + 5 > len ||
        bytes[pos + 1] !== 0x61 ||
        bytes[pos + 2] !== 0x6c ||
        bytes[pos + 3] !== 0x73 ||
        bytes[pos + 4] !== 0x65
      ) {
        return failJson("the body is not strict JSON (invalid literal)");
      }
      pos += 5;
      valKind = "other";
    } else if (b === 0x6e) {
      // 'null'
      if (pos + 4 > len || bytes[pos + 1] !== 0x75 || bytes[pos + 2] !== 0x6c || bytes[pos + 3] !== 0x6c) {
        return failJson("the body is not strict JSON (invalid literal)");
      }
      pos += 4;
      valKind = "other";
    } else {
      return failJson("the body is not strict JSON (unexpected token)");
    }

    // Completed a value; unwind any finished enclosing containers.
    let curKind = valKind;
    let curStart = valStart;
    let curStartUtf16 = valStartUtf16;
    let curEnd = pos;
    let curEndUtf16 = pos - utf16Shrink;
    let curClosed = closedFrame;

    for (;;) {
      recordCompletedValue(curKind, curStart, curStartUtf16, curEnd, curEndUtf16, curClosed);
      if (stack.length === 0) break scanLoop;

      skipWs();
      if (pos >= len) return failJson("the body is not strict JSON (unterminated container)");
      const container = stack[stack.length - 1]!;
      const delim = bytes[pos]!;
      if (container.kind === FRAME_OBJECT) {
        if (delim === 0x2c) {
          // ','
          pos += 1;
          skipWs();
          const keyErr = readObjectKey(container);
          if (keyErr !== undefined) return keyErr;
          continue scanLoop;
        }
        if (delim === 0x7d) {
          // '}'
          pos += 1;
          stack.pop();
          curKind = "object";
          curStart = container.openPos;
          curStartUtf16 = container.openUtf16;
          curEnd = pos;
          curEndUtf16 = pos - utf16Shrink;
          curClosed = container;
          continue;
        }
        return failJson("the body is not strict JSON (expected comma or closing brace)");
      }
      // Array container.
      if (delim === 0x2c) {
        // ','
        pos += 1;
        continue scanLoop;
      }
      if (delim === 0x5d) {
        // ']'
        pos += 1;
        stack.pop();
        curKind = "array";
        curStart = container.openPos;
        curStartUtf16 = container.openUtf16;
        curEnd = pos;
        curEndUtf16 = pos - utf16Shrink;
        curClosed = container;
        continue;
      }
      return failJson("the body is not strict JSON (expected comma or closing bracket)");
    }
  }

  // Verify no trailing content after the root value.
  skipWs();
  if (pos !== len) return failJson("the body is not strict JSON (trailing content)");
  if (rootKind !== "object" || rootObject === undefined) {
    return refusal("not_an_object", "the body is not a JSON object");
  }
  if (globalDupFound) {
    return refusal(
      "duplicate_key",
      checkAllDups
        ? "the body holds a member name twice; the lane refuses rather than re-serializing it"
        : "the top-level object holds a member name twice, so the field to append to is not determined",
    );
  }
  return { ok: true, root: rootObject };
}

// ---------------------------------------------------------------------------------------------
// Piece-table byte splicing (zero copy of untouched slices until single final materialization).
// ---------------------------------------------------------------------------------------------

export interface BytePiece {
  readonly src: Uint8Array;
  readonly start: number;
  readonly end: number;
}

/** Replace logical byte range `[delStart, delEnd)` in `pieces` with `insert` (when non-empty). */
export function splicePieces(pieces: readonly BytePiece[], delStart: number, delEnd: number, insert?: Uint8Array): BytePiece[] {
  const out: BytePiece[] = [];
  let cursor = 0;
  let inserted = false;
  for (const piece of pieces) {
    const len = piece.end - piece.start;
    const pStart = cursor;
    const pEnd = cursor + len;
    cursor = pEnd;

    if (pEnd <= delStart) {
      out.push(piece);
      if (!inserted && pEnd === delStart && delStart === delEnd) {
        if (insert !== undefined && insert.length > 0) out.push({ src: insert, start: 0, end: insert.length });
        inserted = true;
      }
      continue;
    }
    if (pStart >= delEnd) {
      if (!inserted) {
        if (insert !== undefined && insert.length > 0) out.push({ src: insert, start: 0, end: insert.length });
        inserted = true;
      }
      out.push(piece);
      continue;
    }
    if (pStart < delStart) {
      out.push({ src: piece.src, start: piece.start, end: piece.start + (delStart - pStart) });
    }
    if (!inserted) {
      if (insert !== undefined && insert.length > 0) out.push({ src: insert, start: 0, end: insert.length });
      inserted = true;
    }
    if (pEnd > delEnd) {
      out.push({ src: piece.src, start: piece.start + (delEnd - pStart), end: piece.end });
    }
  }
  if (!inserted && insert !== undefined && insert.length > 0) {
    out.push({ src: insert, start: 0, end: insert.length });
  }
  return out;
}

/** Materialize `pieces` into one freshly allocated `Uint8Array`. */
export function materializePieces(pieces: readonly BytePiece[]): Uint8Array {
  let total = 0;
  for (const piece of pieces) total += piece.end - piece.start;
  const out = new Uint8Array(total);
  let at = 0;
  for (const piece of pieces) {
    const len = piece.end - piece.start;
    if (len === 0) continue;
    out.set(piece.src.subarray(piece.start, piece.end), at);
    at += len;
  }
  return out;
}
