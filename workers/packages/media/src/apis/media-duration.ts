/**
 * Pure, zero-dependency in-memory container duration parsers for video and audio media
 * (Video Protocol v2.5: input-media hold sizing and absent-`seconds` `/content` duration measurement).
 *
 * Every parser is total, strictly bounds-checked, never throws, and returns a finite strictly
 * positive duration in seconds or `null` when the container cannot be measured cleanly (fail-closed
 * under the lower-bound billing rule).
 *
 * Supported containers:
 * - Video: ISO BMFF MP4 / QuickTime MOV (`moov` -> `mvhd` v0 32-bit and v1 64-bit, including unaligned
 *   tail slices for bounded HTTP Range probes), WebM / Matroska EBML (`Segment` -> `Info` ->
 *   `TimestampScale` + `Duration`).
 * - Audio: WAV (`RIFF`/`WAVE` `fmt ` + `data`), FLAC (`fLaC` `STREAMINFO`), M4A (ISO BMFF `mvhd`),
 *   MP3 (ID3v2 skip + Xing/Info/VBRI header or full MPEG frame walk), Ogg Vorbis / Opus (BOS codec
 *   header + last `OggS` page granule position).
 */

function readU16BE(b: Uint8Array, o: number): number {
  return ((b[o]! << 8) | b[o + 1]!) >>> 0;
}

function readU16LE(b: Uint8Array, o: number): number {
  return (b[o]! | (b[o + 1]! << 8)) >>> 0;
}

function readU24BE(b: Uint8Array, o: number): number {
  return ((b[o]! << 16) | (b[o + 1]! << 8) | b[o + 2]!) >>> 0;
}

function readU32BE(b: Uint8Array, o: number): number {
  return (((b[o]! << 24) >>> 0) + ((b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!)) >>> 0;
}

function readU32LE(b: Uint8Array, o: number): number {
  return (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | ((b[o + 3]! << 24) >>> 0)) >>> 0;
}

function readU64BE(b: Uint8Array, o: number): bigint {
  return (BigInt(readU32BE(b, o)) << 32n) | BigInt(readU32BE(b, o + 4));
}

function readI64LE(b: Uint8Array, o: number): bigint {
  const lo = BigInt(readU32LE(b, o));
  const hi = BigInt(readU32LE(b, o + 4));
  const raw = (hi << 32n) | lo;
  return raw >= 0x8000_0000_0000_0000n ? raw - 0x1_0000_0000_0000_0000n : raw;
}

function asciiAt(b: Uint8Array, o: number, len: number): string {
  let out = "";
  for (let i = 0; i < len; i += 1) out += String.fromCharCode(b[o + i]!);
  return out;
}

function isPrintableBoxType(b: Uint8Array, o: number): boolean {
  if (o < 0 || o + 4 > b.length) return false;
  for (let i = 0; i < 4; i += 1) {
    const c = b[o + i]!;
    if (c < 0x20 || c > 0x7e) return false;
  }
  return true;
}

function finitePositive(n: number): number | null {
  return Number.isFinite(n) && n > 0 ? n : null;
}

/**
 * Parses an ISO BMFF box header at `offset` within `[0, limit]`.
 * Returns `null` if the header is truncated, malformed, or overflows `limit`.
 */
function readIsoBoxHeader(
  b: Uint8Array,
  offset: number,
  limit: number,
): { readonly type: string; readonly payloadStart: number; readonly end: number } | null {
  if (offset < 0 || offset + 8 > limit) return null;
  const size32 = readU32BE(b, offset);
  const type = asciiAt(b, offset + 4, 4);
  if (size32 === 0) {
    return { type, payloadStart: offset + 8, end: limit };
  }
  if (size32 === 1) {
    if (offset + 16 > limit) return null;
    const size64 = readU64BE(b, offset + 8);
    if (size64 < 16n || size64 > BigInt(limit - offset)) return null;
    return { type, payloadStart: offset + 16, end: offset + Number(size64) };
  }
  if (size32 < 8 || offset + size32 > limit) return null;
  return { type, payloadStart: offset + 8, end: offset + size32 };
}

/** Parses an ISO BMFF `mvhd` payload (v0 32-bit or v1 64-bit) into seconds, or null. */
function parseMvhdPayload(b: Uint8Array, start: number, end: number): number | null {
  if (start + 4 > end) return null;
  const version = b[start]!;
  // ISO/IEC 14496-12: mvhd flags are always 0.
  if (b[start + 1] !== 0 || b[start + 2] !== 0 || b[start + 3] !== 0) return null;
  if (version === 0) {
    if (start + 20 > end) return null;
    const timescale = readU32BE(b, start + 12);
    const duration = readU32BE(b, start + 16);
    if (timescale === 0 || duration === 0 || duration === 0xffff_ffff) return null;
    return finitePositive(duration / timescale);
  }
  if (version === 1) {
    if (start + 32 > end) return null;
    const timescale = readU32BE(b, start + 20);
    const duration = readU64BE(b, start + 24);
    if (timescale === 0 || duration === 0n || duration === 0xffff_ffff_ffff_ffffn) return null;
    return finitePositive(Number(duration) / timescale);
  }
  return null;
}

/** Maximum top-level ISO BMFF boxes walked in Pass 1 (keeps degenerate 8-byte box chains O(1)). */
export const MAX_MP4_TOP_LEVEL_BOXES = 4096;
/** Maximum child boxes walked inside a single `moov` container when searching for `mvhd`. */
export const MAX_MP4_MOOV_CHILD_BOXES = 1024;
/** Maximum byte length accepted by Pass 2 raw `'moov'` tail-slice scanning (2 MiB). */
export const MAX_MP4_TAIL_SCAN_BYTES = 2 * 1024 * 1024;
/** Total child-box inspection budget across all Pass 2 candidate `'moov'` matches in a tail slice. */
const MAX_MP4_TAIL_CHILD_BOXES_TOTAL = 4096;

/** Walks child boxes inside a `moov` container looking for a valid `mvhd` box. */
function parseMoovChildren(
  b: Uint8Array,
  start: number,
  end: number,
  maxBoxes: number = MAX_MP4_MOOV_CHILD_BOXES,
): { readonly duration: number | null; readonly boxesRead: number } {
  let offset = start;
  let boxes = 0;
  const cap = Math.min(maxBoxes, MAX_MP4_MOOV_CHILD_BOXES);
  while (offset + 8 <= end && boxes < cap) {
    const box = readIsoBoxHeader(b, offset, end);
    boxes += 1;
    if (box === null) return { duration: null, boxesRead: boxes };
    if (box.type === "mvhd") {
      return { duration: parseMvhdPayload(b, box.payloadStart, box.end), boxesRead: boxes };
    }
    offset = box.end;
  }
  return { duration: null, boxesRead: boxes };
}

/**
 * Measures duration in seconds from an ISO BMFF (MP4 / QuickTime MOV / M4A) byte buffer using
 * Pass 1 ONLY: an exact structural top-level box walk from offset 0 (O(number of boxes),
 * skipping `mdat` payloads in O(1) and capped at `MAX_MP4_TOP_LEVEL_BOXES`).
 *
 * Also tolerates a faststart `moov` box whose declared size extends past a head Range slice.
 * Never performs raw byte-by-byte `'moov'` scanning (Pass 2), so full customer uploads (up to
 * 50 MiB) cannot trigger synchronous full-buffer CPU scans before hold/balance checks.
 * For unaligned `/content` tail Range slices that start mid-`mdat`, call
 * `parseVideoDurationFromTailSlice` explicitly.
 */
export function parseMp4MoovDuration(bytes: Uint8Array): number | null {
  if (bytes.length < 28) return null;

  // Pass 1: exact structural top-level box walk from offset 0.
  let offset = 0;
  let boxes = 0;
  while (offset + 8 <= bytes.length && boxes < MAX_MP4_TOP_LEVEL_BOXES) {
    const size32 = readU32BE(bytes, offset);
    if (size32 > 1 && size32 < 8) break;
    const type = asciiAt(bytes, offset + 4, 4);
    if (type === "moov") {
      let payloadStart = offset + 8;
      let moovEnd = bytes.length;
      let validHeader = true;
      if (size32 === 1) {
        if (offset + 16 > bytes.length) {
          validHeader = false;
        } else {
          const size64 = readU64BE(bytes, offset + 8);
          if (size64 < 16n) {
            validHeader = false;
          } else {
            payloadStart = offset + 16;
            if (size64 < BigInt(bytes.length - offset)) moovEnd = offset + Number(size64);
          }
        }
      } else if (size32 >= 8 && offset + size32 < bytes.length) {
        moovEnd = offset + size32;
      }
      if (validHeader && payloadStart <= moovEnd) {
        const parsed = parseMoovChildren(bytes, payloadStart, moovEnd);
        if (parsed.duration !== null) return parsed.duration;
      }
    }
    const box = readIsoBoxHeader(bytes, offset, bytes.length);
    if (box === null) break;
    if (box.end <= offset) break;
    offset = box.end;
    boxes += 1;
  }
  return null;
}

/**
 * Measures duration in seconds from a bounded `/content` tail HTTP `Range` slice whose leading
 * bytes may start mid-`mdat` (non-faststart MP4 / QuickTime MOV with `moov` at EOF).
 *
 * Refuses slices larger than `maxSliceBytes` (default `MAX_MP4_TAIL_SCAN_BYTES` = 2 MiB) without
 * scanning. First attempts Pass 1 (`parseMp4MoovDuration`) in case the slice starts at byte 0,
 * then runs Pass 2 (backwards scan for a structurally aligned `'moov'` box ending at EOF or
 * another printable box header, bounded by `MAX_MP4_TAIL_CHILD_BOXES_TOTAL`).
 *
 * Must ONLY be called on bounded `/content` tail slices, never on full customer uploads.
 */
export function parseVideoDurationFromTailSlice(
  bytes: Uint8Array,
  maxSliceBytes: number = MAX_MP4_TAIL_SCAN_BYTES,
): number | null {
  if (bytes.length < 28 || maxSliceBytes <= 0 || bytes.length > maxSliceBytes) return null;

  const structural = parseMp4MoovDuration(bytes);
  if (structural !== null) return structural;

  // Pass 2: bounded backwards scan for an aligned `moov` header inside a partial tail slice.
  // Magic ASCII bytes: 'm'(0x6d) 'o'(0x6f) 'o'(0x6f) 'v'(0x76).
  let remainingChildBoxes = MAX_MP4_TAIL_CHILD_BOXES_TOTAL;
  for (let i = bytes.length - 4; i >= 4 && remainingChildBoxes > 0; i -= 1) {
    if (bytes[i] !== 0x6d || bytes[i + 1] !== 0x6f || bytes[i + 2] !== 0x6f || bytes[i + 3] !== 0x76) {
      continue;
    }
    const boxStart = i - 4;
    const box = readIsoBoxHeader(bytes, boxStart, bytes.length);
    if (box === null || box.type !== "moov") continue;
    // Require `moov` to end cleanly at EOF or directly before another printable box header to avoid false hits in mdat.
    if (box.end !== bytes.length && !(box.end + 8 <= bytes.length && isPrintableBoxType(bytes, box.end + 4))) {
      continue;
    }
    const parsed = parseMoovChildren(bytes, box.payloadStart, box.end, remainingChildBoxes);
    remainingChildBoxes -= parsed.boxesRead;
    if (parsed.duration !== null) return parsed.duration;
  }
  return null;
}

/** Reads an EBML element ID (preserving the leading VINT marker bit, 1..4 bytes). */
function readEbmlId(b: Uint8Array, offset: number, limit: number): { readonly id: number; readonly next: number } | null {
  if (offset >= limit) return null;
  const first = b[offset]!;
  if (first === 0) return null;
  let len = 1;
  let mask = 0x80;
  while ((first & mask) === 0 && len < 4) {
    mask >>>= 1;
    len += 1;
  }
  if ((first & mask) === 0 || offset + len > limit) return null;
  let id = 0;
  for (let i = 0; i < len; i += 1) {
    id = id * 256 + b[offset + i]!;
  }
  return { id, next: offset + len };
}

/** Reads an EBML VINT data size (stripping the leading marker bit, 1..8 bytes); returns `null` size for unknown/unbounded elements. */
function readEbmlSize(
  b: Uint8Array,
  offset: number,
  limit: number,
): { readonly size: number | null; readonly next: number } | null {
  if (offset >= limit) return null;
  const first = b[offset]!;
  if (first === 0) return null;
  let len = 1;
  let mask = 0x80;
  while ((first & mask) === 0 && len < 8) {
    mask >>>= 1;
    len += 1;
  }
  if ((first & mask) === 0 || offset + len > limit) return null;
  let val = BigInt(first & (mask - 1));
  let allOnes = (first & (mask - 1)) === mask - 1;
  for (let i = 1; i < len; i += 1) {
    const byte = b[offset + i]!;
    val = (val << 8n) | BigInt(byte);
    if (byte !== 0xff) allOnes = false;
  }
  if (allOnes) return { size: null, next: offset + len };
  if (val > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return { size: Number(val), next: offset + len };
}

function readEbmlUint(b: Uint8Array, offset: number, len: number): number | null {
  if (len < 1 || len > 8 || offset + len > b.length) return null;
  let v = 0n;
  for (let i = 0; i < len; i += 1) v = (v << 8n) | BigInt(b[offset + i]!);
  if (v > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return Number(v);
}

function readEbmlFloat(b: Uint8Array, offset: number, len: number): number | null {
  if (offset + len > b.length) return null;
  const view = new DataView(b.buffer, b.byteOffset + offset, len);
  if (len === 4) return view.getFloat32(0, false);
  if (len === 8) return view.getFloat64(0, false);
  return null;
}

const EBML_HEADER_ID = 0x1a45dfa3;
const EBML_SEGMENT_ID = 0x18538067;
const EBML_INFO_ID = 0x1549a966;
const EBML_CLUSTER_ID = 0x1f43b675;
const EBML_TIMESTAMP_SCALE_ID = 0x2ad7b1;
const EBML_DURATION_ID = 0x4489;

/** Measures duration in seconds from a WebM / Matroska EBML byte buffer (`Segment` -> `Info`). */
export function parseWebmDuration(bytes: Uint8Array): number | null {
  if (bytes.length < 16 || bytes[0] !== 0x1a || bytes[1] !== 0x45 || bytes[2] !== 0xdf || bytes[3] !== 0xa3) {
    return null;
  }
  let pos = 0;
  let segStart = -1;
  let segEnd = bytes.length;
  for (let step = 0; step < 32 && pos < bytes.length; step += 1) {
    const id = readEbmlId(bytes, pos, bytes.length);
    if (id === null) return null;
    const sz = readEbmlSize(bytes, id.next, bytes.length);
    if (sz === null) return null;
    const dataStart = sz.next;
    const dataEnd = sz.size === null ? bytes.length : Math.min(bytes.length, dataStart + sz.size);
    if (id.id === EBML_SEGMENT_ID) {
      segStart = dataStart;
      segEnd = dataEnd;
      break;
    }
    if (id.id !== EBML_HEADER_ID && sz.size === null) return null;
    if (sz.size === null || dataStart + sz.size > bytes.length) return null;
    pos = dataStart + sz.size;
  }
  if (segStart < 0) return null;

  pos = segStart;
  for (let step = 0; step < 1024 && pos < segEnd; step += 1) {
    const id = readEbmlId(bytes, pos, segEnd);
    if (id === null) return null;
    const sz = readEbmlSize(bytes, id.next, segEnd);
    if (sz === null) return null;
    const dataStart = sz.next;
    if (id.id === EBML_INFO_ID) {
      const infoEnd = sz.size === null ? segEnd : Math.min(segEnd, dataStart + sz.size);
      let timestampScale = 1_000_000;
      let rawDuration: number | null = null;
      let p = dataStart;
      for (let i = 0; i < 256 && p < infoEnd; i += 1) {
        const cid = readEbmlId(bytes, p, infoEnd);
        if (cid === null) break;
        const csz = readEbmlSize(bytes, cid.next, infoEnd);
        if (csz === null || csz.size === null) break;
        const cStart = csz.next;
        const cEnd = cStart + csz.size;
        if (cEnd > infoEnd) break;
        if (cid.id === EBML_TIMESTAMP_SCALE_ID) {
          const ts = readEbmlUint(bytes, cStart, csz.size);
          if (ts !== null && ts > 0) timestampScale = ts;
        } else if (cid.id === EBML_DURATION_ID) {
          rawDuration = readEbmlFloat(bytes, cStart, csz.size);
        }
        p = cEnd;
      }
      if (rawDuration === null) return null;
      return finitePositive((rawDuration * timestampScale) / 1e9);
    }
    if (id.id === EBML_CLUSTER_ID) {
      // Info precedes Clusters in standard WebM; stop scanning media clusters if Info was not before them.
      if (sz.size === null) return null;
    }
    if (sz.size === null || dataStart + sz.size > segEnd) return null;
    pos = dataStart + sz.size;
  }
  return null;
}

/** Measures duration in seconds from a WAV (`RIFF`/`WAVE` `fmt ` + `data`) byte buffer. */
export function parseWavDuration(bytes: Uint8Array): number | null {
  if (bytes.length < 44 || asciiAt(bytes, 0, 4) !== "RIFF" || asciiAt(bytes, 8, 4) !== "WAVE") {
    return null;
  }
  let byteRate = 0;
  let dataSize = 0;
  let offset = 12;
  let chunks = 0;
  while (offset + 8 <= bytes.length && chunks < 1024) {
    const id = asciiAt(bytes, offset, 4);
    const size = readU32LE(bytes, offset + 4);
    const dataStart = offset + 8;
    if (id === "fmt " && size >= 16 && dataStart + 16 <= bytes.length) {
      const channels = readU16LE(bytes, dataStart + 2);
      const sampleRate = readU32LE(bytes, dataStart + 4);
      const headerByteRate = readU32LE(bytes, dataStart + 8);
      const bitsPerSample = readU16LE(bytes, dataStart + 14);
      byteRate = headerByteRate > 0 ? headerByteRate : Math.floor((sampleRate * channels * bitsPerSample) / 8);
    } else if (id === "data") {
      // Clamp to actual remaining bytes so a spoofed chunk header cannot overbill (lower-bound rule).
      dataSize = Math.min(size, Math.max(0, bytes.length - dataStart));
    }
    if (byteRate > 0 && dataSize > 0) {
      return finitePositive(dataSize / byteRate);
    }
    const padded = size + (size & 1);
    if (dataStart + padded <= offset) break;
    offset = dataStart + padded;
    chunks += 1;
  }
  return byteRate > 0 && dataSize > 0 ? finitePositive(dataSize / byteRate) : null;
}

/** Measures duration in seconds from a FLAC (`fLaC` `STREAMINFO`) byte buffer. */
export function parseFlacDuration(bytes: Uint8Array): number | null {
  if (bytes.length < 42 || asciiAt(bytes, 0, 4) !== "fLaC") return null;
  const blockType = bytes[4]! & 0x7f;
  const blockLength = readU24BE(bytes, 5);
  if (blockType !== 0 || blockLength !== 34) return null;
  // STREAMINFO starts at offset 8: sample rate (20 bits) at +10..+12, total samples (36 bits) at +13..+17.
  const base = 8;
  const sampleRate = (bytes[base + 10]! << 12) | (bytes[base + 11]! << 4) | (bytes[base + 12]! >>> 4);
  const totalSamples =
    (BigInt(bytes[base + 13]! & 0x0f) << 32n) |
    (BigInt(bytes[base + 14]!) << 24n) |
    (BigInt(bytes[base + 15]!) << 16n) |
    (BigInt(bytes[base + 16]!) << 8n) |
    BigInt(bytes[base + 17]!);
  if (sampleRate <= 0 || totalSamples <= 0n) return null;
  return finitePositive(Number(totalSamples) / sampleRate);
}

// MPEG audio bitrate tables (kbps), indexed by bitrate index 0..15.
const MP3_BITRATES_V1_L1 = [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448, 0];
const MP3_BITRATES_V1_L2 = [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 0];
const MP3_BITRATES_V1_L3 = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0];
const MP3_BITRATES_V2_L1 = [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256, 0];
const MP3_BITRATES_V2_L23 = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0];

const MP3_SAMPLE_RATES: Readonly<Record<number, readonly [number, number, number]>> = {
  3: [44_100, 48_000, 32_000], // MPEG 1
  2: [22_050, 24_000, 16_000], // MPEG 2
  0: [11_025, 12_000, 8_000], // MPEG 2.5
};

interface MpegFrameHeader {
  readonly versionBits: number;
  readonly layerBits: number;
  readonly bitrateBps: number;
  readonly sampleRate: number;
  readonly samplesPerFrame: number;
  readonly frameLength: number;
  readonly mono: boolean;
}

function parseMpegFrameHeader(b: Uint8Array, offset: number): MpegFrameHeader | null {
  if (offset + 4 > b.length) return null;
  const b0 = b[offset]!;
  const b1 = b[offset + 1]!;
  const b2 = b[offset + 2]!;
  const b3 = b[offset + 3]!;
  if (b0 !== 0xff || (b1 & 0xe0) !== 0xe0) return null;
  const versionBits = (b1 >>> 3) & 0x03;
  const layerBits = (b1 >>> 1) & 0x03;
  if (versionBits === 1 || layerBits === 0) return null;
  const bitrateIdx = (b2 >>> 4) & 0x0f;
  const srIdx = (b2 >>> 2) & 0x03;
  if (bitrateIdx === 0 || bitrateIdx === 15 || srIdx === 3) return null;
  const padding = (b2 >>> 1) & 0x01;
  const mono = ((b3 >>> 6) & 0x03) === 3;
  const srTable = MP3_SAMPLE_RATES[versionBits];
  if (srTable === undefined) return null;
  const sampleRate = srTable[srIdx]!;
  let kbps: number;
  if (versionBits === 3) {
    kbps = layerBits === 3 ? MP3_BITRATES_V1_L1[bitrateIdx]! : layerBits === 2 ? MP3_BITRATES_V1_L2[bitrateIdx]! : MP3_BITRATES_V1_L3[bitrateIdx]!;
  } else {
    kbps = layerBits === 3 ? MP3_BITRATES_V2_L1[bitrateIdx]! : MP3_BITRATES_V2_L23[bitrateIdx]!;
  }
  if (kbps <= 0) return null;
  const bitrateBps = kbps * 1000;
  let samplesPerFrame: number;
  let frameLength: number;
  if (layerBits === 3) {
    samplesPerFrame = 384;
    frameLength = (Math.floor((12 * bitrateBps) / sampleRate) + padding) * 4;
  } else if (layerBits === 2) {
    samplesPerFrame = 1152;
    frameLength = Math.floor((144 * bitrateBps) / sampleRate) + padding;
  } else {
    samplesPerFrame = versionBits === 3 ? 1152 : 576;
    const factor = versionBits === 3 ? 144 : 72;
    frameLength = Math.floor((factor * bitrateBps) / sampleRate) + padding;
  }
  if (frameLength < 4) return null;
  return { versionBits, layerBits, bitrateBps, sampleRate, samplesPerFrame, frameLength, mono };
}

/**
 * Measures duration in seconds from an MP3 byte buffer:
 * skips any ID3v2 tag, checks Xing/Info/VBRI headers, and otherwise walks MPEG audio frames to EOF/ID3v1
 * (accurate for both CBR and unheadered VBR, fail-closed `null` on corrupt/unmeasurable streams).
 */
export function parseMp3Duration(bytes: Uint8Array): number | null {
  if (bytes.length < 4) return null;
  let start = 0;
  if (bytes.length >= 10 && bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) {
    const flags = bytes[5]!;
    if ((bytes[6]! | bytes[7]! | bytes[8]! | bytes[9]!) & 0x80) return null;
    const tagSize = ((bytes[6]! & 0x7f) << 21) | ((bytes[7]! & 0x7f) << 14) | ((bytes[8]! & 0x7f) << 7) | (bytes[9]! & 0x7f);
    start = 10 + tagSize + ((flags & 0x10) !== 0 ? 10 : 0);
    if (start >= bytes.length) return null;
  }

  let end = bytes.length;
  if (end - start >= 128 && asciiAt(bytes, end - 128, 3) === "TAG") {
    end -= 128;
  }

  // Locate the first valid MPEG frame header within 4 KiB after ID3v2.
  const scanLimit = Math.min(end - 4, start + 4096);
  let firstOffset = -1;
  let first: MpegFrameHeader | null = null;
  for (let i = start; i <= scanLimit; i += 1) {
    const hdr = parseMpegFrameHeader(bytes, i);
    if (hdr !== null && i + hdr.frameLength <= end) {
      firstOffset = i;
      first = hdr;
      break;
    }
  }
  if (first === null || firstOffset < 0) return null;

  // Check Xing / Info VBR/CBR header inside the first frame.
  const sideInfo = first.versionBits === 3 ? (first.mono ? 17 : 32) : first.mono ? 9 : 17;
  const xingOffset = firstOffset + 4 + sideInfo;
  if (xingOffset + 8 <= firstOffset + first.frameLength) {
    const tag = asciiAt(bytes, xingOffset, 4);
    if (tag === "Xing" || tag === "Info") {
      const flags = readU32BE(bytes, xingOffset + 4);
      if ((flags & 0x01) !== 0 && xingOffset + 12 <= firstOffset + first.frameLength) {
        const frames = readU32BE(bytes, xingOffset + 8);
        if (frames > 0) return finitePositive((frames * first.samplesPerFrame) / first.sampleRate);
      }
      // Explicit Xing VBR tag without a frame count is unmeasurable without full frame scan; fail closed.
      if (tag === "Xing") return null;
    }
  }

  // Check VBRI header at fixed offset +36 from frame start.
  const vbriOffset = firstOffset + 4 + 32;
  if (vbriOffset + 18 <= firstOffset + first.frameLength && asciiAt(bytes, vbriOffset, 4) === "VBRI") {
    const frames = readU32BE(bytes, vbriOffset + 14);
    if (frames > 0) return finitePositive((frames * first.samplesPerFrame) / first.sampleRate);
    return null;
  }

  // Walk MPEG frames directly from firstOffset to end so both CBR and unheadered VBR are measured accurately.
  let pos = firstOffset;
  let totalSeconds = 0;
  let frameCount = 0;
  while (pos + 4 <= end && frameCount < 500_000) {
    const hdr = parseMpegFrameHeader(bytes, pos);
    if (hdr === null || hdr.versionBits !== first.versionBits || hdr.layerBits !== first.layerBits) {
      // Allow trailing APEv2 / ID3v1 tag only after valid audio frames.
      if (frameCount > 0 && pos + 8 <= end && asciiAt(bytes, pos, 8) === "APETAGEX") break;
      return null;
    }
    if (pos + hdr.frameLength > end) {
      // Truncated final frame: stop without counting partial frame (lower-bound rule).
      break;
    }
    totalSeconds += hdr.samplesPerFrame / hdr.sampleRate;
    pos += hdr.frameLength;
    frameCount += 1;
  }
  return frameCount > 0 ? finitePositive(totalSeconds) : null;
}

/** Measures duration in seconds from an Ogg Vorbis or Ogg Opus byte buffer. */
export function parseOggDuration(bytes: Uint8Array): number | null {
  if (bytes.length < 42 || asciiAt(bytes, 0, 4) !== "OggS" || bytes[4] !== 0) return null;
  const serial = readU32LE(bytes, 14);
  const segCount = bytes[26]!;
  const payloadStart = 27 + segCount;
  if (payloadStart >= bytes.length) return null;
  let payloadLen = 0;
  for (let i = 0; i < segCount; i += 1) payloadLen += bytes[27 + i]!;
  const payloadEnd = Math.min(bytes.length, payloadStart + payloadLen);

  let sampleRate = 0;
  let preSkip = 0;
  if (payloadStart + 16 <= payloadEnd && bytes[payloadStart] === 0x01 && asciiAt(bytes, payloadStart + 1, 6) === "vorbis") {
    sampleRate = readU32LE(bytes, payloadStart + 12);
  } else if (payloadStart + 12 <= payloadEnd && asciiAt(bytes, payloadStart, 8) === "OpusHead") {
    // RFC 7845 section 4: Opus granule positions are always measured at 48 kHz.
    sampleRate = 48_000;
    preSkip = readU16LE(bytes, payloadStart + 10);
  } else {
    return null;
  }
  if (sampleRate <= 0) return null;

  // Scan backwards up to 65,536 bytes (max Ogg page size is 65,307 bytes) for the last page of this stream.
  const scanStart = Math.max(0, bytes.length - 65_536);
  for (let i = bytes.length - 27; i >= scanStart; i -= 1) {
    if (bytes[i] !== 0x4f || bytes[i + 1] !== 0x67 || bytes[i + 2] !== 0x67 || bytes[i + 3] !== 0x53) continue;
    if (bytes[i + 4] !== 0) continue;
    if (readU32LE(bytes, i + 14) !== serial) continue;
    const pageSegs = bytes[i + 26]!;
    if (i + 27 + pageSegs > bytes.length) continue;
    const granule = readI64LE(bytes, i + 6);
    if (granule <= 0n) continue;
    const samples = granule - BigInt(preSkip);
    if (samples <= 0n) return null;
    return finitePositive(Number(samples) / sampleRate);
  }
  return null;
}

/** Measures duration in seconds for a video container (MP4 / QuickTime MOV / WebM), or `null` if unmeasurable. */
export function measureVideoDurationSeconds(bytes: Uint8Array): number | null {
  if (bytes.length < 4) return null;
  if (bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3) {
    return parseWebmDuration(bytes);
  }
  return parseMp4MoovDuration(bytes);
}

/** Measures duration in seconds for an audio container (WAV / FLAC / M4A / OGG / MP3), or `null` if unmeasurable. */
export function measureAudioDurationSeconds(bytes: Uint8Array): number | null {
  if (bytes.length < 4) return null;
  if (bytes.length >= 12 && asciiAt(bytes, 0, 4) === "RIFF" && asciiAt(bytes, 8, 4) === "WAVE") {
    return parseWavDuration(bytes);
  }
  if (asciiAt(bytes, 0, 4) === "fLaC") {
    return parseFlacDuration(bytes);
  }
  if (asciiAt(bytes, 0, 4) === "OggS") {
    return parseOggDuration(bytes);
  }
  if (bytes.length >= 12 && asciiAt(bytes, 4, 4) === "ftyp") {
    return parseMp4MoovDuration(bytes);
  }
  if ((bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) || (bytes[0] === 0xff && (bytes[1]! & 0xe0) === 0xe0)) {
    return parseMp3Duration(bytes);
  }
  return null;
}

const MP4_VIDEO_BRANDS = new Set([
  "isom", "iso2", "iso3", "iso4", "iso5", "iso6",
  "mp41", "mp42", "avc1", "hvc1", "hev1",
  "M4V ", "m4v ", "f4v ", "3gp4", "3gp5", "3gp6", "3g2a", "dash", "msdh", "msix",
]);
const M4A_AUDIO_BRANDS = new Set(["M4A ", "M4B ", "M4P ", "m4a ", "mp42", "isom"]);

/** The media type and file extension of a PNG, JPEG or WebP image. */
export function sniffImage(bytes: Uint8Array): readonly [string, string] | undefined {
  const starts = (sig: readonly number[]) => bytes.length >= sig.length && sig.every((b, i) => bytes[i] === b);
  if (starts([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) return ["image/png", "png"];
  if (starts([0xff, 0xd8, 0xff])) return ["image/jpeg", "jpg"];
  if (bytes.length >= 12 && starts([0x52, 0x49, 0x46, 0x46]) && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50) {
    return ["image/webp", "webp"];
  }
  return undefined;
}

/** Magic-byte sniffer for reference video files: MP4, QuickTime MOV, or WebM. */
export function sniffVideo(bytes: Uint8Array): readonly [string, string] | undefined {
  if (bytes.length >= 12 && asciiAt(bytes, 4, 4) === "ftyp") {
    const brand = asciiAt(bytes, 8, 4);
    if (brand === "qt  ") return ["video/quicktime", "mov"];
    if (MP4_VIDEO_BRANDS.has(brand)) return ["video/mp4", "mp4"];
  }
  if (bytes.length >= 4 && bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3) {
    return ["video/webm", "webm"];
  }
  return undefined;
}

/** Magic-byte sniffer for reference audio files: MP3, WAV, M4A, OGG, or FLAC. */
export function sniffAudio(bytes: Uint8Array): readonly [string, string] | undefined {
  if (bytes.length >= 3 && bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) {
    return ["audio/mpeg", "mp3"];
  }
  if (bytes.length >= 2 && bytes[0] === 0xff && (bytes[1]! & 0xe0) === 0xe0 && (bytes[1]! & 0x18) !== 0x08 && (bytes[1]! & 0x06) !== 0x00) {
    return ["audio/mpeg", "mp3"];
  }
  if (bytes.length >= 12 && asciiAt(bytes, 0, 4) === "RIFF" && asciiAt(bytes, 8, 4) === "WAVE") {
    return ["audio/wav", "wav"];
  }
  if (bytes.length >= 12 && asciiAt(bytes, 4, 4) === "ftyp" && M4A_AUDIO_BRANDS.has(asciiAt(bytes, 8, 4))) {
    return ["audio/mp4", "m4a"];
  }
  if (bytes.length >= 4 && asciiAt(bytes, 0, 4) === "OggS") {
    return ["audio/ogg", "ogg"];
  }
  if (bytes.length >= 4 && asciiAt(bytes, 0, 4) === "fLaC") {
    return ["audio/flac", "flac"];
  }
  return undefined;
}

/** Strict magic-byte check used to detect smuggled raw base64 media payloads in unknown extension fields. */
export function sniffSmuggledMedia(bytes: Uint8Array): boolean {
  if (sniffImage(bytes) !== undefined || sniffVideo(bytes) !== undefined) return true;
  if (bytes.length >= 3 && bytes[0] === 0x49 && bytes[1] === 0x44 && bytes[2] === 0x33) return true;
  if (bytes.length >= 4 && parseMpegFrameHeader(bytes, 0) !== null) return true;
  if (bytes.length >= 12 && asciiAt(bytes, 0, 4) === "RIFF" && asciiAt(bytes, 8, 4) === "WAVE") return true;
  if (bytes.length >= 12 && asciiAt(bytes, 4, 4) === "ftyp" && M4A_AUDIO_BRANDS.has(asciiAt(bytes, 8, 4))) return true;
  if (bytes.length >= 4 && asciiAt(bytes, 0, 4) === "OggS") return true;
  if (bytes.length >= 4 && asciiAt(bytes, 0, 4) === "fLaC") return true;
  return false;
}
