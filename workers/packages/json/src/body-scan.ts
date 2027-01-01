/**
 * Fail-closed streaming single-pass JSON body scanner backed by the reproducibly-built
 * `workers/vendor/json-body-scan/json_body_scan.wasm` module.
 *
 * Fuses four byte/character scans into one streaming pass over fixed (~400 KiB) WASM linear
 * memory:
 *   1. `JsonValueCount` (incremental value count per chunk, even on malformed JSON);
 *   2. `HandleWatch` prefilter (`gtc1_` or `\u003`..`\u007` across chunk boundaries);
 *   3. `scanKeys` (`separators` + `escapedKey` for `@gray/json` duplicate-key & V8 guard);
 *   4. `locateMembers` (top-level object braces, member spans, `SERDE_MAX_DEPTH`, `TooManyMembers`).
 *
 * Concurrency: each `WasmBodyScanner` owns an externalized ~256-byte state snapshot copied into the
 * shared WASM instance synchronously during `push`/`finish`, so arbitrarily many interleaved async
 * uploads share one fixed-memory instance with zero cross-request state leakage and zero memory
 * growth. The shared input scratch buffer (<= 64 KiB) is zeroed on `finish`, `release`, and traps.
 *
 * Fail-closed: if the WASM module is uninitialized, throws, traps, or returns an unexpected status
 * or out-of-range span, the shared instance is scrubbed and discarded and `BodyScanTrapError` is
 * thrown with constant messages only (never interpolating raw error text or customer body bytes).
 * Callers must reject the request and never silently fall back to unverified JS parsing.
 */
import {
  BodyScanTrapError,
  type BodyScanTrapStage,
  type FusedBodyLayout,
  type FusedBodyScan,
  type FusedMemberSpan,
  type FusedScanErrorCode,
} from "./index.ts";

export {
  BodyScanTrapError,
  type BodyScanTrapStage,
  type FusedBodyLayout,
  type FusedBodyScan,
  type FusedMemberSpan,
  type FusedScanErrorCode,
};

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const EXPECTED_INPUT_CAP = 65_536;
const MAX_STATE_SIZE = 4096;
const MAX_MEMBERS_PER_PUSH = 16_384;
const MEMBER_U32S = 5;
const U32_MAX = 0xffff_ffff;
const U64_MAX_SAFE = 0x1f_ffff_ffff_ffff; // Number.MAX_SAFE_INTEGER

/** Options controlling top-level layout collection on `WasmBodyScanner` / `scanBodyBytes`. */
export interface WasmBodyScannerOptions {
  /** Member byte budget matching `@gray/protocol` `locateMembers(..., heldMax)`. Defaults to unbounded. */
  readonly heldMax?: number;
  /**
   * Maximum cumulative body bytes for which top-level member spans are retained and decoded into
   * `FusedBodyScan.layout`. Set to `0` to disable layout collection completely (e.g. `standard-api`
   * and `count_tokens`), or to `BODY_PARSE_MAX_BYTES` so Tier B bodies (`> parseMax`) immediately
   * discard member spans and return `layout: null` without allocating member objects. Defaults to
   * unbounded.
   */
  readonly layoutMaxBytes?: number;
}

interface ScannerExports {
  readonly memory: WebAssembly.Memory;
  input_ptr(): number;
  input_cap(): number;
  state_ptr(): number;
  state_size(): number;
  members_ptr(): number;
  get_member_count(): number;
  init_state(heldMaxLo: number, heldMaxHi: number): void;
  push(len: number): number;
  finish(): number;
  get_value_count(): number;
  get_separators(): number;
  get_escaped_key(): number;
  get_open(): number;
  get_close(): number;
  get_syntax_err(): number;
  get_flags(): number;
}

interface SharedRuntime {
  readonly exports: ScannerExports;
  readonly inputPtr: number;
  readonly inputCap: number;
  readonly statePtr: number;
  readonly stateSize: number;
  readonly membersPtr: number;
  inputDirtyLen: number;
}

let scannerModule: WebAssembly.Module | undefined;
let sharedRuntime: SharedRuntime | undefined;

function scrubRuntimeInput(rt: SharedRuntime | undefined): void {
  if (rt === undefined || rt.inputDirtyLen === 0) return;
  try {
    new Uint8Array(rt.exports.memory.buffer, rt.inputPtr, rt.inputDirtyLen).fill(0);
    rt.inputDirtyLen = 0;
  } catch {
    // Linear memory detached or unavailable; runtime is being discarded.
  }
}

/**
 * Installs the compiled `json_body_scan.wasm` module (or compiles raw bytes under Node). Passing
 * `null` clears the installed module (intended for fail-closed tests).
 */
export function initBodyScanner(source: WebAssembly.Module | BufferSource | null): void {
  scrubRuntimeInput(sharedRuntime);
  sharedRuntime = undefined;
  if (source === null) {
    scannerModule = undefined;
    return;
  }
  // Workers' types declare WebAssembly.Module abstract; workerd hands over a compiled module via CompiledWasm.
  const compile = WebAssembly.Module as unknown as new (bytes: BufferSource) => WebAssembly.Module;
  scannerModule = source instanceof WebAssembly.Module ? source : new compile(source);
}

/** Whether the WASM body scanner module has been installed in this isolate. */
export function hasBodyScanner(): boolean {
  return scannerModule !== undefined;
}

function asFn<T>(value: unknown): T {
  if (typeof value !== "function") {
    throw new BodyScanTrapError("json-body-scan wasm missing required export", "init");
  }
  return value as T;
}

function getRuntime(): SharedRuntime {
  if (sharedRuntime !== undefined) return sharedRuntime;
  if (scannerModule === undefined) {
    throw new BodyScanTrapError("json-body-scan wasm module is not initialized", "init");
  }
  let instance: WebAssembly.Instance;
  try {
    instance = new WebAssembly.Instance(scannerModule);
  } catch {
    throw new BodyScanTrapError("json-body-scan wasm instantiation failed", "init");
  }
  const raw = instance.exports as Record<string, unknown>;
  if (!(raw.memory instanceof WebAssembly.Memory)) {
    throw new BodyScanTrapError("json-body-scan wasm missing memory export", "init");
  }
  const exports: ScannerExports = {
    memory: raw.memory,
    input_ptr: asFn(raw.input_ptr),
    input_cap: asFn(raw.input_cap),
    state_ptr: asFn(raw.state_ptr),
    state_size: asFn(raw.state_size),
    members_ptr: asFn(raw.members_ptr),
    get_member_count: asFn(raw.get_member_count),
    init_state: asFn(raw.init_state),
    push: asFn(raw.push),
    finish: asFn(raw.finish),
    get_value_count: asFn(raw.get_value_count),
    get_separators: asFn(raw.get_separators),
    get_escaped_key: asFn(raw.get_escaped_key),
    get_open: asFn(raw.get_open),
    get_close: asFn(raw.get_close),
    get_syntax_err: asFn(raw.get_syntax_err),
    get_flags: asFn(raw.get_flags),
  };
  let inputPtr: number;
  let inputCap: number;
  let statePtr: number;
  let stateSize: number;
  let membersPtr: number;
  try {
    inputPtr = exports.input_ptr() >>> 0;
    inputCap = exports.input_cap() >>> 0;
    statePtr = exports.state_ptr() >>> 0;
    stateSize = exports.state_size() >>> 0;
    membersPtr = exports.members_ptr() >>> 0;
  } catch {
    throw new BodyScanTrapError("json-body-scan wasm layout probe trapped", "init");
  }
  const memBytes = exports.memory.buffer.byteLength;
  if (
    inputCap !== EXPECTED_INPUT_CAP ||
    stateSize === 0 ||
    stateSize > MAX_STATE_SIZE ||
    inputPtr + inputCap > memBytes ||
    statePtr + stateSize > memBytes ||
    (membersPtr & 3) !== 0 ||
    membersPtr + MAX_MEMBERS_PER_PUSH * MEMBER_U32S * 4 > memBytes
  ) {
    throw new BodyScanTrapError("json-body-scan wasm linear memory layout out of bounds", "init");
  }
  sharedRuntime = { exports, inputPtr, inputCap, statePtr, stateSize, membersPtr, inputDirtyLen: 0 };
  return sharedRuntime;
}

function splitHeldMax(heldMax: number): readonly [number, number] {
  if (!Number.isFinite(heldMax) || heldMax >= U64_MAX_SAFE) return [U32_MAX, U32_MAX];
  if (heldMax <= 0) return [0, 0];
  const floored = Math.floor(heldMax);
  const lo = floored >>> 0;
  const hi = Math.floor(floored / 0x1_0000_0000) >>> 0;
  return [lo, hi];
}

function hexNibble(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x37;
  if (code >= 0x61 && code <= 0x66) return code - 0x57;
  return -1;
}

/**
 * Decodes an RFC 8259 JSON string token (`bytes[ks..ke]`, including quotes) without `JSON.parse`:
 * preserves UTF-8 BOM (`ignoreBOM: true`) and lone UTF-16 surrogates identically to `exactStrings`
 * and never interpolates raw customer bytes into error messages.
 */
function decodeTopLevelKey(bytes: Uint8Array, ks: number, ke: number, hasEscape: boolean): string {
  if (bytes[ks] !== 0x22 || bytes[ke - 1] !== 0x22) {
    throw new BodyScanTrapError("json-body-scan invalid top-level key quotes", "finish");
  }
  let raw: string;
  try {
    raw = UTF8_DECODER.decode(bytes.subarray(ks + 1, ke - 1));
  } catch {
    throw new BodyScanTrapError("json-body-scan invalid top-level key UTF-8", "finish");
  }
  if (!hasEscape) return raw;

  let out = "";
  let at = 0;
  const len = raw.length;
  while (at < len) {
    const slash = raw.indexOf("\\", at);
    if (slash === -1) {
      out += raw.slice(at);
      break;
    }
    if (slash > at) out += raw.slice(at, slash);
    if (slash + 1 >= len) {
      throw new BodyScanTrapError("json-body-scan invalid escape in top-level key", "finish");
    }
    const esc = raw.charCodeAt(slash + 1);
    switch (esc) {
      case 0x22: // \"
        out += '"';
        at = slash + 2;
        break;
      case 0x5c: // \\
        out += "\\";
        at = slash + 2;
        break;
      case 0x2f: // \/
        out += "/";
        at = slash + 2;
        break;
      case 0x62: // \b
        out += "\b";
        at = slash + 2;
        break;
      case 0x66: // \f
        out += "\f";
        at = slash + 2;
        break;
      case 0x6e: // \n
        out += "\n";
        at = slash + 2;
        break;
      case 0x72: // \r
        out += "\r";
        at = slash + 2;
        break;
      case 0x74: // \t
        out += "\t";
        at = slash + 2;
        break;
      case 0x75: {
        // \uXXXX
        if (slash + 5 >= len) {
          throw new BodyScanTrapError("json-body-scan invalid escape in top-level key", "finish");
        }
        const h0 = hexNibble(raw.charCodeAt(slash + 2));
        const h1 = hexNibble(raw.charCodeAt(slash + 3));
        const h2 = hexNibble(raw.charCodeAt(slash + 4));
        const h3 = hexNibble(raw.charCodeAt(slash + 5));
        if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) {
          throw new BodyScanTrapError("json-body-scan invalid escape in top-level key", "finish");
        }
        out += String.fromCharCode((h0 << 12) | (h1 << 8) | (h2 << 4) | h3);
        at = slash + 6;
        break;
      }
      default:
        throw new BodyScanTrapError("json-body-scan invalid escape in top-level key", "finish");
    }
  }
  return out;
}

function resolveOptions(options?: number | WasmBodyScannerOptions): { readonly heldMax: number; readonly layoutMaxBytes: number } {
  if (typeof options === "number") {
    return { heldMax: options, layoutMaxBytes: Number.MAX_SAFE_INTEGER };
  }
  return {
    heldMax: options?.heldMax ?? Number.MAX_SAFE_INTEGER,
    layoutMaxBytes: options?.layoutMaxBytes ?? Number.MAX_SAFE_INTEGER,
  };
}

/**
 * Streaming single-pass WASM scanner session for one HTTP request body.
 * Safe across interleaved async `push(chunk)` calls on concurrent requests.
 */
export class WasmBodyScanner {
  private readonly heldMax: number;
  private readonly layoutMaxBytes: number;
  private readonly state: Uint8Array;
  private memberChunks: Uint32Array[] = [];
  private memberCount = 0;
  private collectLayout: boolean;
  private totalBytes = 0;
  private values = 0;
  private finished = false;
  private trapped = false;

  constructor(options?: number | WasmBodyScannerOptions) {
    const resolved = resolveOptions(options);
    this.heldMax = resolved.heldMax;
    this.layoutMaxBytes = resolved.layoutMaxBytes;
    this.collectLayout = this.layoutMaxBytes > 0;
    const rt = getRuntime();
    this.state = new Uint8Array(rt.stateSize);
    const [lo, hi] = splitHeldMax(this.heldMax);
    try {
      rt.exports.init_state(lo, hi);
      this.state.set(new Uint8Array(rt.exports.memory.buffer, rt.statePtr, rt.stateSize));
    } catch (error) {
      scrubRuntimeInput(rt);
      sharedRuntime = undefined;
      this.trapped = true;
      this.memberChunks = [];
      this.memberCount = 0;
      this.state.fill(0);
      throw error instanceof BodyScanTrapError
        ? error
        : new BodyScanTrapError("json-body-scan init_state trapped", "init");
    }
  }

  /** Current `JsonValueCount` across all pushed chunks so far. */
  get valueCount(): number {
    return this.values;
  }

  /**
   * Releases retained member spans and scrubs state and shared WASM input scratch memory.
   * Safe to call on aborted, timed-out, or completed request reads.
   */
  release(): void {
    this.collectLayout = false;
    this.memberChunks = [];
    this.memberCount = 0;
    this.state.fill(0);
    scrubRuntimeInput(sharedRuntime);
  }

  /** Feeds the next chunk and returns the live `JsonValueCount`. Throws `BodyScanTrapError` fail-closed on trap/error. */
  push(chunk: Uint8Array): number {
    if (this.trapped) throw new BodyScanTrapError("json-body-scan session is poisoned after a trap", "push");
    if (this.finished) throw new BodyScanTrapError("json-body-scan session already finished", "push");
    if (chunk.byteLength === 0) return this.values;
    const rt = getRuntime();
    const { exports: ex, inputPtr, inputCap, statePtr, stateSize, membersPtr } = rt;
    try {
      new Uint8Array(ex.memory.buffer, statePtr, stateSize).set(this.state);
      for (let off = 0; off < chunk.byteLength; off += inputCap) {
        const end = Math.min(chunk.byteLength, off + inputCap);
        const slice = chunk.subarray(off, end);
        if (slice.byteLength > rt.inputDirtyLen) rt.inputDirtyLen = slice.byteLength;
        new Uint8Array(ex.memory.buffer, inputPtr, slice.byteLength).set(slice);
        const rc = ex.push(slice.byteLength);
        if (typeof rc !== "number" || !Number.isInteger(rc) || rc < 0) {
          throw new BodyScanTrapError("json-body-scan push returned invalid status", "push");
        }
        this.values = rc;
        this.totalBytes += slice.byteLength;
        if (this.collectLayout) {
          if (this.totalBytes > this.layoutMaxBytes) {
            this.collectLayout = false;
            this.memberChunks = [];
            this.memberCount = 0;
          } else {
            const memberCount = ex.get_member_count() >>> 0;
            if (memberCount > MAX_MEMBERS_PER_PUSH) {
              throw new BodyScanTrapError("json-body-scan member count exceeds bound", "push");
            }
            if (memberCount > 0) {
              // Copy raw u32 tuples into a compact typed chunk (4 bytes/u32, zero JS array doubling).
              this.memberChunks.push(new Uint32Array(ex.memory.buffer, membersPtr, memberCount * MEMBER_U32S).slice());
              this.memberCount += memberCount;
            }
          }
        }
      }
      this.state.set(new Uint8Array(ex.memory.buffer, statePtr, stateSize));
      return this.values;
    } catch (error) {
      scrubRuntimeInput(rt);
      sharedRuntime = undefined;
      this.trapped = true;
      this.collectLayout = false;
      this.memberChunks = [];
      this.memberCount = 0;
      this.state.fill(0);
      throw error instanceof BodyScanTrapError
        ? error
        : new BodyScanTrapError("json-body-scan push trapped", "push");
    }
  }

  /**
   * Finalizes the scan at EOF and decodes top-level member keys from the held `bytes` when layout
   * collection stayed within `layoutMaxBytes`. Always clears `memberSpans` and zeroes shared WASM
   * input scratch memory before returning or throwing.
   */
  finish(bytes: Uint8Array): FusedBodyScan {
    if (this.trapped) throw new BodyScanTrapError("json-body-scan session is poisoned after a trap", "finish");
    if (this.finished) throw new BodyScanTrapError("json-body-scan session already finished", "finish");
    if (bytes.byteLength !== this.totalBytes) {
      this.trapped = true;
      this.release();
      throw new BodyScanTrapError("json-body-scan byteLength mismatch", "finish");
    }
    const rt = getRuntime();
    const { exports: ex, statePtr, stateSize } = rt;
    let fin: number;
    let valueCount: number;
    let separators: number;
    let open: number;
    let close: number;
    let flags: number;
    try {
      new Uint8Array(ex.memory.buffer, statePtr, stateSize).set(this.state);
      fin = ex.finish();
      if (fin !== 0 && fin !== 1 && fin !== 2 && fin !== 3) {
        throw new BodyScanTrapError("json-body-scan finish returned invalid status", "finish");
      }
      valueCount = ex.get_value_count() >>> 0;
      separators = ex.get_separators() >>> 0;
      open = ex.get_open();
      close = ex.get_close();
      flags = ex.get_flags() >>> 0;
    } catch (error) {
      scrubRuntimeInput(rt);
      sharedRuntime = undefined;
      this.trapped = true;
      this.collectLayout = false;
      this.memberChunks = [];
      this.memberCount = 0;
      this.state.fill(0);
      throw error instanceof BodyScanTrapError
        ? error
        : new BodyScanTrapError("json-body-scan finish trapped", "finish");
    } finally {
      scrubRuntimeInput(rt);
      this.state.fill(0);
    }
    this.finished = true;

    const rootIsObject = (flags & 1) !== 0;
    const tooManyMembers = (flags & 2) !== 0;
    const hasLoneSurrogate = (flags & 4) !== 0;
    const mayHoldHandles = (flags & 8) !== 0;
    const escapedKey = (flags & 16) !== 0;
    const hasSpecialNumber = (flags & 64) !== 0;
    const errorCode: FusedScanErrorCode =
      fin === 0 ? "none" : fin === 1 ? "invalid_json" : fin === 2 ? "invalid_utf8" : "max_depth";

    let layout: FusedBodyLayout | null = null;
    try {
      if (this.collectLayout && fin === 0 && rootIsObject && !tooManyMembers) {
        if (open < 0 || close <= open || close >= bytes.byteLength) {
          this.trapped = true;
          throw new BodyScanTrapError("json-body-scan returned invalid object braces", "finish");
        }
        const members: FusedMemberSpan[] = new Array(this.memberCount);
        let outIdx = 0;
        for (let c = 0; c < this.memberChunks.length; c += 1) {
          const chunk = this.memberChunks[c]!;
          for (let base = 0; base < chunk.length; base += MEMBER_U32S) {
            const ks = chunk[base]!;
            const ke = chunk[base + 1]!;
            const kflags = chunk[base + 2]!;
            const vs = chunk[base + 3]!;
            const ve = chunk[base + 4]!;
            if (ke < ks + 2 || ke > bytes.byteLength || vs < ke || ve < vs || ve > close) {
              this.trapped = true;
              throw new BodyScanTrapError("json-body-scan returned out-of-bounds member span", "finish");
            }
            let key: string;
            try {
              key = decodeTopLevelKey(bytes, ks, ke, (kflags & 1) !== 0);
            } catch (error) {
              this.trapped = true;
              throw error instanceof BodyScanTrapError
                ? error
                : new BodyScanTrapError("json-body-scan key decode failed", "finish");
            }
            members[outIdx++] = { key, keyStart: ks, valueStart: vs, valueEnd: ve };
          }
        }
        layout = { open, close, members };
      }
    } finally {
      this.collectLayout = false;
      this.memberChunks = [];
      this.memberCount = 0;
    }

    return {
      byteLength: bytes.byteLength,
      valueCount,
      mayHoldHandles,
      ok: fin === 0,
      errorCode,
      hasLoneSurrogate,
      hasSpecialNumber,
      separators,
      escapedKey,
      rootIsObject,
      tooManyMembers,
      heldMax: this.heldMax,
      layout,
    };
  }
}

/** One-shot fused WASM scan over a complete `Uint8Array`. */
export function scanBodyBytes(bytes: Uint8Array, options?: number | WasmBodyScannerOptions): FusedBodyScan {
  const scanner = new WasmBodyScanner(options);
  try {
    scanner.push(bytes);
    return scanner.finish(bytes);
  } finally {
    scanner.release();
  }
}
