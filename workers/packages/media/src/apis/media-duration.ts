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
 *   MP3 (ID3v2 skip + Xing/Info/VBRI header and MPEG frame walk), Ogg Vorbis / Opus (BOS codec
 *   header + the largest `OggS` page granule position).
 * - Uploads also by their playable timeline (`measureInputVideoDurationSeconds`): MP4 sample tables and fragments,
 *   WebM blocks. Every walk is bounded by the buffer's bytes, each step O(1), never by a count of boxes, elements,
 *   chunks or frames, so padding a player skips cannot cut a walk short.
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

/** A four-character box type as the big-endian u32 its bytes spell. */
function fourcc(s: string): number {
  return ((s.charCodeAt(0) << 24) | (s.charCodeAt(1) << 16) | (s.charCodeAt(2) << 8) | s.charCodeAt(3)) >>> 0;
}

const BOX_MOOV = fourcc("moov");
const BOX_MVHD = fourcc("mvhd");
const BOX_TRAK = fourcc("trak");
const BOX_TKHD = fourcc("tkhd");
const BOX_EDTS = fourcc("edts");
const BOX_ELST = fourcc("elst");
const BOX_MDIA = fourcc("mdia");
const BOX_MDHD = fourcc("mdhd");
const BOX_MINF = fourcc("minf");
const BOX_STBL = fourcc("stbl");
const BOX_STTS = fourcc("stts");
const BOX_MVEX = fourcc("mvex");
const BOX_TREX = fourcc("trex");
const BOX_MOOF = fourcc("moof");
const BOX_TRAF = fourcc("traf");
const BOX_TFHD = fourcc("tfhd");
const BOX_TRUN = fourcc("trun");

/** An ISO BMFF box: its type as `fourcc` spells it, where its payload starts, and where it ends. */
type IsoBox = { readonly code: number; readonly payloadStart: number; readonly end: number };

/**
 * Parses an ISO BMFF box header at `offset` within `[0, limit]`.
 * Returns `null` if the header is truncated, malformed, or overflows `limit`. A box spans at least 8 bytes.
 */
function readIsoBoxHeader(b: Uint8Array, offset: number, limit: number): IsoBox | null {
  if (offset < 0 || offset + 8 > limit) return null;
  const size32 = readU32BE(b, offset);
  const code = readU32BE(b, offset + 4);
  if (size32 === 0) {
    return { code, payloadStart: offset + 8, end: limit };
  }
  if (size32 === 1) {
    if (offset + 16 > limit) return null;
    const size64 = readU64BE(b, offset + 8);
    if (size64 < 16n || size64 > BigInt(limit - offset)) return null;
    return { code, payloadStart: offset + 16, end: offset + Number(size64) };
  }
  if (size32 < 8 || offset + size32 > limit) return null;
  return { code, payloadStart: offset + 8, end: offset + size32 };
}

/**
 * Visits the boxes of `[start, end)` in order, stopping at the first malformed header. The walk is bounded by bytes,
 * not by a count of boxes: each step is O(1) and moves at least 8 bytes, so it reads at most (end - start) / 8 headers,
 * and a header's payload (an `mdat`) is skipped by its size, never read. A count cap would let a client put more
 * padding boxes than the cap before the box that matters, which made the clip unmeasurable and its input seconds 0
 * (2026-12-15 review: 4,100 empty `free` boxes before `moov` or the first `moof`).
 */
function eachIsoChild(b: Uint8Array, start: number, end: number, visit: (box: IsoBox) => void): void {
  let offset = start;
  while (offset + 8 <= end) {
    const box = readIsoBoxHeader(b, offset, end);
    if (box === null) return;
    visit(box);
    offset = box.end;
  }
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

/** Maximum byte length accepted by Pass 2 raw `'moov'` tail-slice scanning (2 MiB). */
export const MAX_MP4_TAIL_SCAN_BYTES = 2 * 1024 * 1024;
/** Total child-box inspection budget across all Pass 2 candidate `'moov'` matches in a tail slice. */
const MAX_MP4_TAIL_CHILD_BOXES_TOTAL = 4096;

/**
 * Walks child boxes inside a `moov` container looking for a valid `mvhd` box, reading at most `maxBoxes` headers.
 * Pass 1 reads them all (bounded by the `moov`'s bytes); Pass 2 shares one budget across its candidate matches,
 * which may overlap.
 */
function parseMoovChildren(
  b: Uint8Array,
  start: number,
  end: number,
  maxBoxes: number = Number.POSITIVE_INFINITY,
): { readonly duration: number | null; readonly boxesRead: number } {
  let offset = start;
  let boxes = 0;
  while (offset + 8 <= end && boxes < maxBoxes) {
    const box = readIsoBoxHeader(b, offset, end);
    boxes += 1;
    if (box === null) return { duration: null, boxesRead: boxes };
    if (box.code === BOX_MVHD) {
      return { duration: parseMvhdPayload(b, box.payloadStart, box.end), boxesRead: boxes };
    }
    offset = box.end;
  }
  return { duration: null, boxesRead: boxes };
}

/**
 * Measures duration in seconds from an ISO BMFF (MP4 / QuickTime MOV / M4A) byte buffer using
 * Pass 1 ONLY: an exact structural top-level box walk from offset 0, each step O(1) (`mdat` payloads
 * are skipped by size), bounded by the buffer's bytes rather than a count of boxes (`eachIsoChild` says why).
 *
 * Also tolerates a faststart `moov` box whose declared size extends past a head Range slice.
 * Never performs raw byte-by-byte `'moov'` scanning (Pass 2), so a full customer upload (up to
 * 50 MiB) is walked header by header, never scanned byte by byte, before hold/balance checks.
 * For unaligned `/content` tail Range slices that start mid-`mdat`, call
 * `parseVideoDurationFromTailSlice` explicitly.
 */
export function parseMp4MoovDuration(bytes: Uint8Array): number | null {
  if (bytes.length < 28) return null;

  // Pass 1: exact structural top-level box walk from offset 0.
  let offset = 0;
  while (offset + 8 <= bytes.length) {
    const size32 = readU32BE(bytes, offset);
    if (size32 > 1 && size32 < 8) break;
    if (readU32BE(bytes, offset + 4) === BOX_MOOV) {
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
    if (box === null || box.code !== BOX_MOOV) continue;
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

/**
 * Most tracks whose fragment durations are kept (1,024): above libavformat's default limit of 1,000 streams a file.
 * Every track's own sample table is measured whatever its place; only fragments of tracks past this are not added.
 */
export const MAX_MP4_TRACKS = 1024;
/**
 * The most of a track's start an edit list (MP4 `elst` media_time) or a codec delay (WebM `CodecDelay`) trims, in
 * seconds. Both mark the encoder's priming and the decoder's delay, which a player skips: AAC's 1,024 or 2,112 samples,
 * Opus's 6.5 ms, a few B-frames, all well under a second. A larger value trims no more, so a forged one cannot shorten
 * a clip by more than this.
 */
export const MAX_START_TRIM_SECONDS = 1;
/**
 * How far an upload's timeline may run past its duration header and still leave the header as the measure (0.1 s):
 * the priming, decoder delay and timestamp rounding the trims above do not catch, so an honest whole-second clip
 * holds its whole seconds rather than one more. A header written short by more than this loses to the timeline.
 */
export const HEADER_TOLERANCE_SECONDS = 0.1;

interface TrackTimeline {
  readonly timescale: number;
  /** The track's sample durations so far (its `stts`, then its fragments' `trun`s), in its timescale. */
  ticks: number;
  /** The first edit's media_time: where presentation starts in the media, in its timescale. */
  readonly trim: number;
}

/** A track's playable seconds: its samples less the start its edit list skips (at most MAX_START_TRIM_SECONDS). */
function trackSeconds(track: TrackTimeline): number | null {
  const trim = Math.min(track.trim, track.timescale * MAX_START_TRIM_SECONDS);
  return finitePositive((track.ticks - trim) / track.timescale);
}

/** A full box's field at `v0` bytes into its payload (version 0) or `v1` bytes (version 1), as a u32. */
function fullBoxU32(b: Uint8Array, box: IsoBox, v0: number, v1: number): number | null {
  if (box.payloadStart + 4 > box.end) return null;
  const at = box.payloadStart + (b[box.payloadStart] === 1 ? v1 : v0);
  return at + 4 <= box.end ? readU32BE(b, at) : null;
}

/**
 * The media_time of an `elst`'s first edit that is not empty (an empty edit's media_time is -1): where the track's
 * presentation starts, in its media timescale. 0 when there is none or it is malformed.
 */
function elstStart(b: Uint8Array, box: IsoBox): number {
  const p = box.payloadStart;
  if (p + 8 > box.end) return 0;
  const v1 = b[p] === 1;
  const entrySize = v1 ? 20 : 12;
  const entries = readU32BE(b, p + 4);
  for (let i = 0, at = p + 8; i < entries && at + entrySize <= box.end; i += 1, at += entrySize) {
    const mediaTime = v1 ? Number(BigInt.asIntN(64, readU64BE(b, at + 8))) : readU32BE(b, at + 4) | 0;
    if (mediaTime === -1) continue;
    return mediaTime >= 0 ? mediaTime : 0;
  }
  return 0;
}

/** A `trak`'s track id, media timescale, `stts` total and first edit's start, or null when it names no id or timescale. */
function readTrak(b: Uint8Array, trak: IsoBox): { readonly id: number; readonly track: TrackTimeline } | null {
  // Written from the visitors below: an object, so the reads after them are not narrowed to the initial nulls.
  const found: { id: number | null; timescale: number | null; ticks: number; trim: number } = { id: null, timescale: null, ticks: 0, trim: 0 };
  eachIsoChild(b, trak.payloadStart, trak.end, (child) => {
    if (child.code === BOX_TKHD) found.id = fullBoxU32(b, child, 12, 20);
    else if (child.code === BOX_EDTS) {
      eachIsoChild(b, child.payloadStart, child.end, (edit) => {
        if (edit.code === BOX_ELST) found.trim = elstStart(b, edit);
      });
    }
    if (child.code !== BOX_MDIA) return;
    eachIsoChild(b, child.payloadStart, child.end, (media) => {
      if (media.code === BOX_MDHD) found.timescale = fullBoxU32(b, media, 12, 20);
      if (media.code !== BOX_MINF) return;
      eachIsoChild(b, media.payloadStart, media.end, (info) => {
        if (info.code !== BOX_STBL) return;
        eachIsoChild(b, info.payloadStart, info.end, (table) => {
          if (table.code !== BOX_STTS || table.payloadStart + 8 > table.end) return;
          // Every entry the box holds is read: 8 bytes each, so the box's own size bounds the loop.
          const entries = readU32BE(b, table.payloadStart + 4);
          for (let i = 0, at = table.payloadStart + 8; i < entries && at + 8 <= table.end; i += 1, at += 8) {
            found.ticks += readU32BE(b, at) * readU32BE(b, at + 4);
          }
        });
      });
    });
  });
  if (found.id === null || found.timescale === null || found.timescale === 0) return null;
  return { id: found.id, track: { timescale: found.timescale, ticks: found.ticks, trim: found.trim } };
}

/**
 * Adds a `moof`'s `trun` sample durations to the kept tracks of its `tfhd` track_ID: per sample, else `tfhd`'s
 * default_sample_duration, else `trex`'s. Every per-sample field the box holds is read: at least 4 bytes each.
 */
function addMoof(b: Uint8Array, moof: IsoBox, tracks: ReadonlyMap<number, readonly TrackTimeline[]>, trexDefaults: ReadonlyMap<number, number>): void {
  eachIsoChild(b, moof.payloadStart, moof.end, (traf) => {
    if (traf.code !== BOX_TRAF) return;
    // Written from the visitor below: an object, so the reads in it are not narrowed to the initial nulls.
    const fragment: { id: number | null; defaultDuration: number | null } = { id: null, defaultDuration: null };
    eachIsoChild(b, traf.payloadStart, traf.end, (child) => {
      const p = child.payloadStart;
      if (p + 8 > child.end) return;
      const flags = readU24BE(b, p + 1);
      if (child.code === BOX_TFHD) {
        fragment.id = readU32BE(b, p + 4);
        // Optional fields in order: base_data_offset (8), sample_description_index (4), default_sample_duration (4).
        const at = p + 8 + (flags & 0x01 ? 8 : 0) + (flags & 0x02 ? 4 : 0);
        fragment.defaultDuration = flags & 0x08 && at + 4 <= child.end ? readU32BE(b, at) : null;
        return;
      }
      if (child.code !== BOX_TRUN || fragment.id === null) return;
      const kept = tracks.get(fragment.id);
      if (kept === undefined) return;
      const count = readU32BE(b, p + 4);
      let ticks = 0;
      if ((flags & 0x100) === 0) {
        ticks = count * (fragment.defaultDuration ?? trexDefaults.get(fragment.id) ?? 0);
      } else {
        // Each sample's fields: duration (0x100), size (0x200), flags (0x400), composition offset (0x800).
        const stride = 4 * (1 + (flags & 0x200 ? 1 : 0) + (flags & 0x400 ? 1 : 0) + (flags & 0x800 ? 1 : 0));
        let at = p + 8 + (flags & 0x01 ? 4 : 0) + (flags & 0x04 ? 4 : 0);
        for (let i = 0; i < count && at + 4 <= child.end; i += 1, at += stride) ticks += readU32BE(b, at);
      }
      for (const track of kept) track.ticks += ticks;
    });
  });
}

/**
 * The playable length of an ISO BMFF (MP4 / MOV / M4A) upload in seconds, read from its sample tables rather than
 * from `mvhd`: per track, the `stts` total plus every `moof`'s `trun` durations, in that track's `mdhd` timescale,
 * less the start its edit list skips (`elst` media_time, at most MAX_START_TRIM_SECONDS: AAC priming, B-frame
 * delay); the longest track. A player times samples by these tables, so a header written shorter than the media does
 * not shorten it. The walk is structural like `parseMp4MoovDuration` and bounded by the upload's bytes: every box
 * header and table entry read is O(1) and at least 4 bytes long. Heap stays bounded: fragments are added to at most
 * MAX_MP4_TRACKS tracks (all traks of one id among them, so a decoy trak cannot take a track's fragments), and
 * `trex` defaults are kept only for those tracks. Null when no track names its id and timescale. For full uploads;
 * not for `/content` slices.
 */
export function parseMp4TimelineDuration(bytes: Uint8Array): number | null {
  if (bytes.length < 16) return null;
  const tracks = new Map<number, TrackTimeline[]>();
  const trexDefaults = new Map<number, number>();
  // Written from the visitors below: an object, so the read after them is not narrowed to the initial values.
  const state: { kept: number; longest: number | null } = { kept: 0, longest: null };
  const consider = (seconds: number | null): void => {
    if (seconds !== null && (state.longest === null || seconds > state.longest)) state.longest = seconds;
  };
  eachIsoChild(bytes, 0, bytes.length, (box) => {
    if (box.code === BOX_MOOF) {
      addMoof(bytes, box, tracks, trexDefaults);
      return;
    }
    if (box.code !== BOX_MOOV) return;
    eachIsoChild(bytes, box.payloadStart, box.end, (child) => {
      if (child.code !== BOX_TRAK) return;
      const read = readTrak(bytes, child);
      if (read === null) return;
      // The trak's own table counts wherever it stands; it is kept for fragments while there is room.
      consider(trackSeconds(read.track));
      if (state.kept >= MAX_MP4_TRACKS) return;
      const same = tracks.get(read.id);
      if (same === undefined) tracks.set(read.id, [read.track]);
      else same.push(read.track);
      state.kept += 1;
    });
    // After every trak of this moov is read, since `mvex` may stand before them: one default for each kept track id.
    eachIsoChild(bytes, box.payloadStart, box.end, (child) => {
      if (child.code !== BOX_MVEX) return;
      eachIsoChild(bytes, child.payloadStart, child.end, (x) => {
        // trex: version/flags, track_ID, default_sample_description_index, default_sample_duration.
        if (x.code !== BOX_TREX || x.payloadStart + 16 > x.end) return;
        const id = readU32BE(bytes, x.payloadStart + 4);
        if (tracks.has(id)) trexDefaults.set(id, readU32BE(bytes, x.payloadStart + 12));
      });
    });
  });
  for (const same of tracks.values()) for (const track of same) consider(trackSeconds(track));
  return state.longest;
}

/** The larger of two measures, either of which may be missing. */
function longerOf(a: number | null, b: number | null): number | null {
  if (a === null) return b;
  if (b === null) return a;
  return Math.max(a, b);
}

/**
 * An upload's measure from its duration header and its playable timeline: the header, unless the timeline runs
 * past it by more than HEADER_TOLERANCE_SECONDS or there is no header; then the timeline.
 */
function headerUnlessLonger(header: number | null, timeline: number | null): number | null {
  if (timeline === null) return header;
  if (header === null) return timeline;
  return timeline > header + HEADER_TOLERANCE_SECONDS ? timeline : header;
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
  // Number arithmetic: exact while the value stays below 2^53, and a value at or above it never rounds below 2^53, so
  // the MAX_SAFE_INTEGER check below still refuses it. (BigInt per element cost the cluster walk most of its time.)
  let val = first & (mask - 1);
  let allOnes = val === mask - 1;
  for (let i = 1; i < len; i += 1) {
    const byte = b[offset + i]!;
    val = val * 256 + byte;
    if (byte !== 0xff) allOnes = false;
  }
  if (allOnes) return { size: null, next: offset + len };
  if (val > Number.MAX_SAFE_INTEGER) return null;
  return { size: val, next: offset + len };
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

const EBML_CLUSTER_TIMESTAMP_ID = 0xe7;
const EBML_SIMPLE_BLOCK_ID = 0xa3;
const EBML_BLOCK_GROUP_ID = 0xa0;
const EBML_BLOCK_ID = 0xa1;
const EBML_TRACKS_ID = 0x1654ae6b;
const EBML_TRACK_ENTRY_ID = 0xae;
const EBML_TRACK_NUMBER_ID = 0xd7;
const EBML_CODEC_DELAY_ID = 0x56aa;
/** A Segment's top-level element ids: an unknown-size Cluster ends where one of these starts (Matroska section 6.2). */
const EBML_SEGMENT_CHILD_IDS = new Set([0x114d9b74, EBML_INFO_ID, EBML_TRACKS_ID, EBML_CLUSTER_ID, 0x1c53bb6b, 0x1941a469, 0x1043a770, 0x1254c367]);
/** Most WebM tracks whose CodecDelay is kept apart; blocks of any other track count with no delay subtracted. */
const MAX_WEBM_TRACKS = 1024;

/** A block's track number and its timecode relative to its cluster (after the track number VINT, a signed 16-bit value). */
function webmBlock(b: Uint8Array, start: number, end: number): { readonly track: number | null; readonly rel: number } | null {
  const track = readEbmlSize(b, start, end);
  if (track === null || track.next + 2 > end) return null;
  const raw = (b[track.next]! << 8) | b[track.next + 1]!;
  return { track: track.size, rel: raw >= 0x8000 ? raw - 0x10000 : raw };
}

/**
 * Visits the known-size elements of `[start, end)` in order, stopping at the first malformed or unknown-size one.
 * Each step is O(1) and moves at least 2 bytes: bounded by the bytes, not by a count of elements.
 */
function eachEbmlChild(b: Uint8Array, start: number, end: number, visit: (id: number, dataStart: number, dataEnd: number) => void): void {
  let p = start;
  while (p < end) {
    const id = readEbmlId(b, p, end);
    const sz = id === null ? null : readEbmlSize(b, id.next, end);
    if (id === null || sz === null || sz.size === null || sz.next + sz.size > end) return;
    visit(id.id, sz.next, sz.next + sz.size);
    p = sz.next + sz.size;
  }
}

/**
 * The playable length of a WebM / Matroska upload in seconds, read from its blocks rather than from `Info/Duration`:
 * per track, the latest block start (Cluster Timestamp + the block's timecode) times TimestampScale, less the track's
 * CodecDelay (at most MAX_START_TRIM_SECONDS; Opus writes 6.5 ms), as Matroska says to subtract it from every block
 * timestamp; the longest track. A block's own length is not counted (BlockDuration neither), so this is short by at
 * most one frame, which also absorbs the timestamps' rounding to TimestampScale: an honest 10 s clip measures under 10.
 *
 * Duration is optional and client-written; a browser's MediaRecorder writes none, and writes the Segment and its
 * Clusters with unknown sizes, which this walk follows (a Cluster of unknown size ends at the next top-level id). The
 * Segment's declared size is the client's too, so the walk runs to the end of the upload. Known-size elements are
 * skipped by size, so the walk is bounded by bytes: each element read is O(1) and at least 2 bytes long, and padding
 * (Void elements) costs a client bytes, not a cut-off walk. Null when no block is found.
 */
export function parseWebmTimeline(bytes: Uint8Array): number | null {
  if (bytes.length < 16 || bytes[0] !== 0x1a || bytes[1] !== 0x45 || bytes[2] !== 0xdf || bytes[3] !== 0xa3) return null;
  let pos = 0;
  let segStart = -1;
  while (pos < bytes.length) {
    const id = readEbmlId(bytes, pos, bytes.length);
    const sz = id === null ? null : readEbmlSize(bytes, id.next, bytes.length);
    if (id === null || sz === null) return null;
    if (id.id === EBML_SEGMENT_ID) {
      segStart = sz.next;
      break;
    }
    if (sz.size === null) return null;
    pos = sz.next + sz.size;
  }
  if (segStart < 0) return null;
  const segEnd = bytes.length;

  let timestampScale = 1_000_000;
  const named = new Map<number, { readonly delayNs: number; latest: number | null }>();
  // An object, so the read after the walk is not narrowed to the initial null by the closures' writes.
  const other: { latest: number | null } = { latest: null };
  const note = (track: number | null, ticks: number): void => {
    const kept = track === null ? undefined : named.get(track);
    const into = kept ?? other;
    if (into.latest === null || ticks > into.latest) into.latest = ticks;
  };
  pos = segStart;
  walk: while (pos < segEnd) {
    const id = readEbmlId(bytes, pos, segEnd);
    const sz = id === null ? null : readEbmlSize(bytes, id.next, segEnd);
    if (id === null || sz === null) break;
    const dataStart = sz.next;
    if (id.id !== EBML_CLUSTER_ID) {
      if (sz.size === null) break;
      const dataEnd = Math.min(segEnd, dataStart + sz.size);
      if (id.id === EBML_INFO_ID) {
        eachEbmlChild(bytes, dataStart, dataEnd, (child, start, end) => {
          if (child !== EBML_TIMESTAMP_SCALE_ID) return;
          const ts = readEbmlUint(bytes, start, end - start);
          if (ts !== null && ts > 0) timestampScale = ts;
        });
      } else if (id.id === EBML_TRACKS_ID) {
        eachEbmlChild(bytes, dataStart, dataEnd, (child, start, end) => {
          if (child !== EBML_TRACK_ENTRY_ID) return;
          const entry: { number: number | null; delayNs: number } = { number: null, delayNs: 0 };
          eachEbmlChild(bytes, start, end, (field, fs, fe) => {
            if (field === EBML_TRACK_NUMBER_ID) entry.number = readEbmlUint(bytes, fs, fe - fs);
            else if (field === EBML_CODEC_DELAY_ID) entry.delayNs = readEbmlUint(bytes, fs, fe - fs) ?? 0;
          });
          if (entry.number !== null && !named.has(entry.number) && named.size < MAX_WEBM_TRACKS) named.set(entry.number, { delayNs: entry.delayNs, latest: null });
        });
      }
      pos = dataStart + sz.size;
      continue;
    }
    const clusterEnd = sz.size === null ? segEnd : Math.min(segEnd, dataStart + sz.size);
    let clusterTs = 0;
    let p = dataStart;
    while (p < clusterEnd) {
      const cid = readEbmlId(bytes, p, clusterEnd);
      if (cid === null) break walk;
      if (sz.size === null && EBML_SEGMENT_CHILD_IDS.has(cid.id)) break;
      const csz = readEbmlSize(bytes, cid.next, clusterEnd);
      if (csz === null || csz.size === null || csz.next + csz.size > clusterEnd) break walk;
      const cStart = csz.next;
      const cEnd = cStart + csz.size;
      if (cid.id === EBML_CLUSTER_TIMESTAMP_ID) {
        clusterTs = readEbmlUint(bytes, cStart, csz.size) ?? clusterTs;
      } else if (cid.id === EBML_SIMPLE_BLOCK_ID) {
        const block = webmBlock(bytes, cStart, cEnd);
        if (block !== null) note(block.track, clusterTs + block.rel);
      } else if (cid.id === EBML_BLOCK_GROUP_ID) {
        const at = clusterTs;
        eachEbmlChild(bytes, cStart, cEnd, (child, start, end) => {
          if (child !== EBML_BLOCK_ID) return;
          const block = webmBlock(bytes, start, end);
          if (block !== null) note(block.track, at + block.rel);
        });
      }
      p = cEnd;
    }
    pos = sz.size === null ? p : clusterEnd;
  }
  const seconds = (ticks: number, delayNs: number): number | null =>
    finitePositive((ticks * timestampScale - Math.min(Math.max(0, delayNs), MAX_START_TRIM_SECONDS * 1e9)) / 1e9);
  let longest = other.latest === null ? null : seconds(other.latest, 0);
  for (const track of named.values()) {
    if (track.latest !== null) longest = longerOf(longest, seconds(track.latest, track.delayNs));
  }
  return longest;
}

/** Measures duration in seconds from a WAV (`RIFF`/`WAVE` `fmt ` + `data`) byte buffer. */
export function parseWavDuration(bytes: Uint8Array): number | null {
  if (bytes.length < 44 || asciiAt(bytes, 0, 4) !== "RIFF" || asciiAt(bytes, 8, 4) !== "WAVE") {
    return null;
  }
  let byteRate = 0;
  let dataSize = 0;
  let offset = 12;
  // Bounded by bytes, not a count of chunks: each chunk header is O(1) and 8 bytes, and its payload is skipped by size.
  // A count cap let 1,100 empty chunks before `data` make a clip unmeasurable (2026-12-15 review).
  while (offset + 8 <= bytes.length) {
    const id = readU32BE(bytes, offset) === 0x666d7420 ? "fmt " : readU32BE(bytes, offset) === 0x64617461 ? "data" : "";
    const size = readU32LE(bytes, offset + 4);
    const dataStart = offset + 8;
    if (id === "fmt " && size >= 16 && dataStart + 16 <= bytes.length) {
      const channels = readU16LE(bytes, dataStart + 2);
      const sampleRate = readU32LE(bytes, dataStart + 4);
      const formatTag = readU16LE(bytes, dataStart);
      const headerByteRate = readU32LE(bytes, dataStart + 8);
      const bitsPerSample = readU16LE(bytes, dataStart + 14);
      const formatByteRate = Math.floor((sampleRate * channels * bitsPerSample) / 8);
      // For uncompressed PCM (1), IEEE float (3) and WAVE_FORMAT_EXTENSIBLE (0xfffe) the byte rate is fixed by the
      // format's own fields, and players time the data by them: a stated byte rate above it is a header written to
      // shorten the clip, so the smaller rate (the longer duration) is taken. Compressed formats keep the stated rate.
      const pcm = formatTag === 1 || formatTag === 3 || formatTag === 0xfffe;
      byteRate =
        headerByteRate > 0 && formatByteRate > 0 && pcm ? Math.min(headerByteRate, formatByteRate) : headerByteRate > 0 ? headerByteRate : formatByteRate;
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

  // The first frame: at `start`, else the first one past it a decoder would lock on to. The search runs to the end
  // of the upload (each byte O(1)), so bytes put between the tag and the audio do not make the clip unmeasurable.
  let firstOffset = -1;
  let first: MpegFrameHeader | null = null;
  const atStart = parseMpegFrameHeader(bytes, start);
  if (atStart !== null && start + atStart.frameLength <= end) {
    firstOffset = start;
    first = atStart;
  } else {
    for (let i = start + 1; i + 4 <= end; i += 1) {
      const hdr = lockedFrame(bytes, i, end, null);
      if (hdr !== null) {
        firstOffset = i;
        first = hdr;
        break;
      }
    }
  }
  if (first === null || firstOffset < 0) return null;

  // A Xing / Info or VBRI header states the frame count. It is the client's to write, so it bounds nothing alone: the
  // frames are walked too and the longer measure is kept. The header's own frame carries no audio and is not walked,
  // so an honest count and the walk agree exactly and a whole-second clip is not rounded up.
  let stated: number | null = null;
  let tagged = false;
  const sideInfo = first.versionBits === 3 ? (first.mono ? 17 : 32) : first.mono ? 9 : 17;
  const xingOffset = firstOffset + 4 + sideInfo;
  if (xingOffset + 8 <= firstOffset + first.frameLength) {
    const tag = asciiAt(bytes, xingOffset, 4);
    if (tag === "Xing" || tag === "Info") {
      tagged = true;
      const flags = readU32BE(bytes, xingOffset + 4);
      if ((flags & 0x01) !== 0 && xingOffset + 12 <= firstOffset + first.frameLength) {
        const frames = readU32BE(bytes, xingOffset + 8);
        if (frames > 0) stated = finitePositive((frames * first.samplesPerFrame) / first.sampleRate);
      }
    }
  }
  const vbriOffset = firstOffset + 4 + 32;
  if (!tagged && vbriOffset + 18 <= firstOffset + first.frameLength && asciiAt(bytes, vbriOffset, 4) === "VBRI") {
    tagged = true;
    const frames = readU32BE(bytes, vbriOffset + 14);
    if (frames > 0) stated = finitePositive((frames * first.samplesPerFrame) / first.sampleRate);
  }
  return headerUnlessLonger(stated, walkMp3Frames(bytes, tagged ? firstOffset + first.frameLength : firstOffset, end, first));
}

/** Whether `h` is a frame of the same stream as `stream`: one MPEG version, layer and sample rate. */
function sameStream(h: MpegFrameHeader, stream: MpegFrameHeader): boolean {
  return h.versionBits === stream.versionBits && h.layerBits === stream.layerBits && h.sampleRate === stream.sampleRate;
}

/**
 * A frame at `at` (of `stream`, when given) a decoder resyncing would lock on to: whole, and followed by another frame
 * of its stream or by the end, so a stray 0xFF in junk is not taken for one.
 */
function lockedFrame(b: Uint8Array, at: number, end: number, stream: MpegFrameHeader | null): MpegFrameHeader | null {
  const h = parseMpegFrameHeader(b, at);
  if (h === null || (stream !== null && !sameStream(h, stream))) return null;
  const next = at + h.frameLength;
  if (next > end) return null;
  if (next === end) return h;
  const after = parseMpegFrameHeader(b, next);
  return after !== null && sameStream(after, h) ? h : null;
}

/**
 * Walks MPEG audio frames from `from` to `end` (CBR and unheadered VBR alike): their total length in seconds, or null
 * when no whole frame is found. Bytes that are no frame of the stream are skipped to the next frame a decoder would
 * lock on to, as decoders resync, rather than ending the walk: one stray byte after a forged Xing count's 21st frame
 * left the count as the measure (2026-12-15 review). `pos` only moves forward and each byte costs at most two header
 * parses, so the walk is bounded by the upload's bytes.
 */
function walkMp3Frames(bytes: Uint8Array, from: number, end: number, first: MpegFrameHeader): number | null {
  let pos = from;
  let totalSeconds = 0;
  let frameCount = 0;
  while (pos + 4 <= end) {
    const hdr = parseMpegFrameHeader(bytes, pos);
    if (hdr !== null && sameStream(hdr, first)) {
      // Truncated final frame: stop without counting partial frame (lower-bound rule).
      if (pos + hdr.frameLength > end) break;
      totalSeconds += hdr.samplesPerFrame / hdr.sampleRate;
      pos += hdr.frameLength;
      frameCount += 1;
      continue;
    }
    // A trailing APEv2 tag ends the audio.
    if (frameCount > 0 && pos + 8 <= end && asciiAt(bytes, pos, 8) === "APETAGEX") break;
    let next = pos + 1;
    while (next + 4 <= end && lockedFrame(bytes, next, end, first) === null) next += 1;
    pos = next;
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

  // Every page of the stream is walked, forward, and the largest granule position counts: the last page's granule
  // is a player's measure, and a forward walk finds it wherever the client put it. Bytes that are no page are skipped
  // to the next `OggS` capture pattern, so bytes appended after the last page do not hide it (a backward scan of the
  // last 64 KiB did). Each page is O(its 255 lacing values) and at least 27 bytes; each skipped byte O(1).
  let best = 0n;
  let pos = 0;
  while (pos + 27 <= bytes.length) {
    if (bytes[pos] !== 0x4f || bytes[pos + 1] !== 0x67 || bytes[pos + 2] !== 0x67 || bytes[pos + 3] !== 0x53 || bytes[pos + 4] !== 0) {
      pos += 1;
      continue;
    }
    const pageSegs = bytes[pos + 26]!;
    if (pos + 27 + pageSegs > bytes.length) break;
    let body = 0;
    for (let i = 0; i < pageSegs; i += 1) body += bytes[pos + 27 + i]!;
    const pageEnd = pos + 27 + pageSegs + body;
    if (pageEnd > bytes.length) break;
    if (readU32LE(bytes, pos + 14) === serial) {
      const granule = readI64LE(bytes, pos + 6);
      if (granule > best) best = granule;
    }
    pos = pageEnd;
  }
  if (best <= 0n) return null;
  const samples = best - BigInt(preSkip);
  if (samples <= 0n) return null;
  return finitePositive(Number(samples) / sampleRate);
}

/**
 * Measures duration in seconds for a video container (MP4 / QuickTime MOV / WebM) from its duration header, or `null`
 * if unmeasurable. This is the `/content` probe's measure of a provider's output (head and tail Range slices, where
 * sample tables and later clusters are cut off); a client's upload is measured by `measureInputVideoDurationSeconds`.
 */
export function measureVideoDurationSeconds(bytes: Uint8Array): number | null {
  if (bytes.length < 4) return null;
  if (bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3) {
    return parseWebmDuration(bytes);
  }
  return parseMp4MoovDuration(bytes);
}

/**
 * Measures an uploaded reference video's duration in seconds (MP4 / QuickTime MOV / WebM), or `null` if unmeasurable:
 * its duration header, unless its playable timeline (`parseMp4TimelineDuration`, `parseWebmTimeline`) runs longer by
 * more than HEADER_TOLERANCE_SECONDS, or there is no header. The header is the client's to write; the timeline is what
 * a player, and the provider, plays. So a header written short cannot shrink the input seconds Gray holds, a clip whose
 * header is empty (fragmented MP4, a MediaRecorder WebM) is measured by its timeline, and an honest header stays the
 * measure when priming or rounding puts the timeline a few milliseconds past it. The hold only bounds what settles:
 * input seconds settle at min(provider-reported, measured), so a longer measure never bills more than the provider
 * reports.
 */
export function measureInputVideoDurationSeconds(bytes: Uint8Array): number | null {
  if (bytes.length < 4) return null;
  if (bytes[0] === 0x1a && bytes[1] === 0x45 && bytes[2] === 0xdf && bytes[3] === 0xa3) {
    return headerUnlessLonger(parseWebmDuration(bytes), parseWebmTimeline(bytes));
  }
  return headerUnlessLonger(parseMp4MoovDuration(bytes), parseMp4TimelineDuration(bytes));
}

/**
 * Measures an uploaded reference audio clip's duration in seconds (WAV / FLAC / M4A / OGG / MP3), or `null` if
 * unmeasurable. Only uploads are measured here. M4A and MP3 keep their header (`mvhd`, the Xing/VBRI count) unless
 * their timeline (sample tables, the frames) runs longer by more than HEADER_TOLERANCE_SECONDS; WAV takes a PCM
 * format's own byte rate; Ogg its largest granule (`measureInputVideoDurationSeconds` says why).
 */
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
    return headerUnlessLonger(parseMp4MoovDuration(bytes), parseMp4TimelineDuration(bytes));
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
