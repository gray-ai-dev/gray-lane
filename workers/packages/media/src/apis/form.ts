/**
 * Multipart forms of the upload APIs (crates/gray-gateway/src/apis/mod.rs `boundary`,
 * `receive_form`): the boundary read from the content type before the body is (a form without one
 * cannot be read: 400 `multipart_form_required`), then the parts in order, bounded in number and
 * label length.
 *
 * The media type is parsed by `content-type` (jshttp, RFC 9110 media types; the server uses
 * multer/mime); the body by the platform's `FormData` parser (the Fetch standard's
 * multipart/form-data parser; the server uses multer). One known difference: the platform decodes a
 * text field as UTF-8 with replacement characters, where the server refuses a text field that is
 * not valid UTF-8 (`invalid_form_field`).
 */
import { ApiError } from "@gray/errors";
import { isTokenValid, parse as parseContentType } from "content-type";
import type { FormPart } from "./types.ts";

/** Most fields a multipart request may carry (mod.rs `MAX_PARTS`). */
export const MAX_PARTS = 64;
/** Longest field name, file name or content type (mod.rs `MAX_PART_LABEL`). */
export const MAX_PART_LABEL = 256;

const isOws = (code: number): boolean => code === 0x20 || code === 0x09;
const isQuotedHeaderChar = (code: number): boolean => code === 0x09 || (code >= 0x20 && code <= 0x7e) || (code >= 0xa0 && code <= 0xff);

/**
 * Validates the full RFC 9110 `multipart/form-data` header grammar before handing off to
 * `content-type` 3's lenient `parse()`: rejects malformed sibling parameters, trailing garbage,
 * unquoted delimiters/whitespace, unclosed quotes, non-Latin1/control characters, and duplicate
 * `boundary` parameters so `formBoundary()` never diverges from `Multipasta` or `formBoundaryOf()`.
 */
function hasStrictMultipartHeader(value: string): boolean {
  const len = value.length;
  let i = 0;
  while (i < len && isOws(value.charCodeAt(i))) i += 1;
  const typeStart = i;
  while (i < len && value.charCodeAt(i) !== 0x3b && !isOws(value.charCodeAt(i))) i += 1;
  if (value.slice(typeStart, i).toLowerCase() !== "multipart/form-data") return false;
  while (i < len && isOws(value.charCodeAt(i))) i += 1;
  if (i < len && value.charCodeAt(i) !== 0x3b) return false;

  let boundaries = 0;
  while (i < len) {
    if (value.charCodeAt(i) !== 0x3b) return false;
    i += 1;
    while (i < len && isOws(value.charCodeAt(i))) i += 1;
    const nameStart = i;
    while (i < len && value.charCodeAt(i) !== 0x3d) i += 1;
    if (i >= len || !isTokenValid(value, nameStart, i)) return false;
    if (value.slice(nameStart, i).toLowerCase() === "boundary") {
      boundaries += 1;
      if (boundaries > 1) return false;
    }
    i += 1; // skip "="
    if (i >= len) return false;
    if (value.charCodeAt(i) === 0x22) {
      i += 1;
      let closed = false;
      while (i < len) {
        const code = value.charCodeAt(i);
        if (code === 0x22) {
          i += 1;
          closed = true;
          break;
        }
        if (code === 0x5c) {
          i += 1;
          if (i >= len || !isQuotedHeaderChar(value.charCodeAt(i))) return false;
          i += 1;
          continue;
        }
        if (!isQuotedHeaderChar(code)) return false;
        i += 1;
      }
      if (!closed) return false;
    } else {
      const valStart = i;
      while (i < len && value.charCodeAt(i) !== 0x3b && !isOws(value.charCodeAt(i))) i += 1;
      if (!isTokenValid(value, valStart, i)) return false;
    }
    while (i < len && isOws(value.charCodeAt(i))) i += 1;
    if (i < len && value.charCodeAt(i) !== 0x3b) return false;
  }
  return boundaries === 1;
}

/** `boundary`: the boundary of a multipart form's content type, or undefined. */
export function formBoundary(value: string | null): string | undefined {
  if (value === null || !hasStrictMultipartHeader(value)) return undefined;
  const parsed = parseContentType(value);
  if (parsed.type !== "multipart/form-data") return undefined;
  const boundary = parsed.parameters.boundary;
  if (boundary === undefined || boundary.length === 0) return undefined;
  for (let i = 0; i < boundary.length; i += 1) {
    const code = boundary.charCodeAt(i);
    if (code < 0x20 || code > 0x7e) return undefined;
  }
  return boundary;
}

const invalidMultipart = () => new ApiError(400, "invalid_multipart");

/** Rust's `char::is_control`: the general category Cc, exactly U+0000..=U+001F and U+007F..=U+009F. */
function isControl(code: number): boolean {
  return code <= 0x1f || (code >= 0x7f && code <= 0x9f);
}

/** A field name, file name or content type: non-empty, at most 256 bytes, no control character. */
function label(s: string): string | undefined {
  if (s.length === 0 || new TextEncoder().encode(s).length > MAX_PART_LABEL) return undefined;
  for (const ch of s) if (isControl(ch.codePointAt(0) as number)) return undefined;
  return s;
}

/**
 * `receive_form`: the fields of a whole multipart body, in order. Codes: `multipart_form_required`
 * (no boundary), `invalid_multipart` (unreadable, or a bad label), `too_many_form_fields`.
 */
export async function receiveForm(contentTypeValue: string | null, body: Uint8Array): Promise<FormPart[]> {
  if (formBoundary(contentTypeValue) === undefined) throw new ApiError(400, "multipart_form_required");
  let form: FormData;
  try {
    form = await new Response(body, { headers: { "content-type": contentTypeValue as string } }).formData();
  } catch {
    throw invalidMultipart();
  }
  const parts: FormPart[] = [];
  const utf8 = new TextEncoder();
  for (const [rawName, value] of form.entries()) {
    if (parts.length === MAX_PARTS) throw new ApiError(400, "too_many_form_fields");
    const name = label(rawName);
    if (name === undefined) throw invalidMultipart();
    if (typeof value === "string") {
      parts.push({ name, fileName: undefined, contentType: undefined, data: utf8.encode(value) });
      continue;
    }
    const file = value as File;
    const fileName = label(file.name);
    if (fileName === undefined) throw invalidMultipart();
    const type = file.type.length === 0 ? undefined : file.type;
    if (type !== undefined && new TextEncoder().encode(type).length > MAX_PART_LABEL) throw invalidMultipart();
    parts.push({ name, fileName, contentType: type, data: new Uint8Array(await file.arrayBuffer()) });
  }
  return parts;
}
