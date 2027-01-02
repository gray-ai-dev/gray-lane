#![no_std]

use core::cell::UnsafeCell;
use core::mem::size_of;
use core::panic::PanicInfo;

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

const MAX_DEPTH: usize = 127;
const BUF_SIZE: usize = 65_536;
// Shortest JSON top-level member is `"":0,` (5 bytes): at most 65_536 / 5 + 1 = 13_108 members
// can complete within one 64 KiB chunk, so 16_384 slots cannot overflow inside a single push().
const MAX_MEMBERS_PER_PUSH: usize = 16_384;
const MEMBER_U32S: usize = 5;
const MEMBER_HELD_BYTES: u64 = 128;
const MAX_OFFSET: u32 = 0x7FFF_FFFF;

// Scanner parser states.
const ST_VALUE: u8 = 0;
const ST_STRING: u8 = 1;
const ST_STR_ESC: u8 = 2;
const ST_STR_U1: u8 = 3;
const ST_STR_U2: u8 = 4;
const ST_STR_U3: u8 = 5;
const ST_STR_U4: u8 = 6;
const ST_UTF8_1: u8 = 7;
const ST_UTF8_2: u8 = 8;
const ST_UTF8_3: u8 = 9;
const ST_UTF8_E0: u8 = 10;
const ST_UTF8_ED: u8 = 11;
const ST_UTF8_F0: u8 = 12;
const ST_UTF8_F4: u8 = 13;
const ST_NUM_MINUS: u8 = 14;
const ST_NUM_ZERO: u8 = 15;
const ST_NUM_INT: u8 = 16;
const ST_NUM_DOT: u8 = 17;
const ST_NUM_FRAC: u8 = 18;
const ST_NUM_EXP: u8 = 19;
const ST_NUM_EXPSIGN: u8 = 20;
const ST_NUM_EXPDIG: u8 = 21;
const ST_TRUE_1: u8 = 22;
const ST_TRUE_2: u8 = 23;
const ST_TRUE_3: u8 = 24;
const ST_FALSE_1: u8 = 25;
const ST_FALSE_2: u8 = 26;
const ST_FALSE_3: u8 = 27;
const ST_FALSE_4: u8 = 28;
const ST_NULL_1: u8 = 29;
const ST_NULL_2: u8 = 30;
const ST_NULL_3: u8 = 31;
const ST_AFTER_VAL: u8 = 32;
const ST_OBJ_FIRST: u8 = 33;
const ST_OBJ_KEY: u8 = 34;
const ST_OBJ_COLON: u8 = 35;
const ST_ARR_FIRST: u8 = 36;

// Syntax error codes stored in `Scanner.syntax_err`.
const SYNTAX_OK: u8 = 0;
const SYNTAX_INVALID_JSON: u8 = 1;
const SYNTAX_INVALID_UTF8: u8 = 2;
const SYNTAX_MAX_DEPTH: u8 = 3;

// Negative return codes from push()/finish() for contract/argument violations.
const ERR_BAD_ARG: i32 = -100;
const ERR_OVERFLOW: i32 = -101;
const ERR_MEMBER_OVERFLOW: i32 = -102;

struct GlobalCell<T>(UnsafeCell<T>);
// wasm32-unknown-unknown without atomics is strictly single-threaded.
unsafe impl<T> Sync for GlobalCell<T> {}

impl<T> GlobalCell<T> {
    const fn new(v: T) -> Self {
        Self(UnsafeCell::new(v))
    }
    #[inline(always)]
    fn get(&self) -> *mut T {
        self.0.get()
    }
}

#[repr(C)]
struct Scanner {
    // 64-bit fields first for clean alignment.
    held_max: u64,
    held_bytes: u64,
    // 32-bit fields.
    offset: u32,
    vc_values: u32,
    separators: u32,
    open_pos: i32,
    close_pos: i32,
    cur_key_start: u32,
    cur_key_end: u32,
    cur_key_utf16: u32,
    cur_val_start: u32,
    cur_val_end: u32,
    // 16-bit fields.
    u_acc: u16,
    // 8-bit fields.
    depth: u8,
    state: u8,
    syntax_err: u8,
    vc_in_string: u8,
    vc_escaped: u8,
    escaped_key: u8,
    str_has_escape: u8,
    str_has_non_ascii: u8,
    str_is_key: u8,
    cur_key_flags: u8,
    has_val_start: u8,
    root_is_object: u8,
    root_done: u8,
    too_many_members: u8,
    has_lone_surrogate: u8,
    pending_high_surr: u8,
    may_hold_handles: u8,
    has_special_number: u8,
    num_digits: u8,
    hw_carry_len: u8,
    hw_carry: [u8; 4],
    // Container stack: 0 = array, 1 = object.
    stack: [u8; MAX_DEPTH],
}

impl Scanner {
    const fn zeroed() -> Self {
        Self {
            held_max: u64::MAX,
            held_bytes: 0,
            offset: 0,
            vc_values: 0,
            separators: 0,
            open_pos: -1,
            close_pos: -1,
            cur_key_start: 0,
            cur_key_end: 0,
            cur_key_utf16: 0,
            cur_val_start: 0,
            cur_val_end: 0,
            u_acc: 0,
            depth: 0,
            state: ST_VALUE,
            syntax_err: SYNTAX_OK,
            vc_in_string: 0,
            vc_escaped: 0,
            escaped_key: 0,
            str_has_escape: 0,
            str_has_non_ascii: 0,
            str_is_key: 0,
            cur_key_flags: 0,
            has_val_start: 0,
            root_is_object: 0,
            root_done: 0,
            too_many_members: 0,
            has_lone_surrogate: 0,
            pending_high_surr: 0,
            may_hold_handles: 0,
            has_special_number: 0,
            num_digits: 0,
            hw_carry_len: 0,
            hw_carry: [0; 4],
            stack: [0; MAX_DEPTH],
        }
    }
}

static INPUT_BUF: GlobalCell<[u8; BUF_SIZE]> = GlobalCell::new([0u8; BUF_SIZE]);
static MEMBERS_BUF: GlobalCell<[u32; MAX_MEMBERS_PER_PUSH * MEMBER_U32S]> =
    GlobalCell::new([0u32; MAX_MEMBERS_PER_PUSH * MEMBER_U32S]);
static MEMBER_COUNT: GlobalCell<u32> = GlobalCell::new(0);
static STATE: GlobalCell<Scanner> = GlobalCell::new(Scanner::zeroed());

#[inline(always)]
fn is_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\n' || b == b'\r'
}

#[inline(always)]
fn hex_val(b: u8) -> i32 {
    match b {
        b'0'..=b'9' => (b - b'0') as i32,
        b'a'..=b'f' => (b - b'a' + 10) as i32,
        b'A'..=b'F' => (b - b'A' + 10) as i32,
        _ => -1,
    }
}

#[inline(always)]
fn is_handle_escape_5(b: &[u8]) -> bool {
    b.len() >= 5
        && b[0] == b'\\'
        && b[1] == b'u'
        && b[2] == b'0'
        && b[3] == b'0'
        && b[4] >= b'3'
        && b[4] <= b'7'
}

#[inline(always)]
fn is_gtc1_5(b: &[u8]) -> bool {
    b.len() >= 5 && b[0] == b'g' && b[1] == b't' && b[2] == b'c' && b[3] == b'1' && b[4] == b'_'
}

fn scan_handles_slice(buf: &[u8]) -> bool {
    let len = buf.len();
    if len < 5 {
        return false;
    }
    let mut i: usize = 0;

    #[cfg(target_feature = "simd128")]
    unsafe {
        use core::arch::wasm32::*;
        let v_g = u8x16_splat(b'g');
        let v_t = u8x16_splat(b't');
        let v_bs = u8x16_splat(b'\\');
        let v_u = u8x16_splat(b'u');
        while i + 16 <= len {
            let v = v128_load(buf.as_ptr().add(i) as *const v128);
            let m_g = u8x16_bitmask(u8x16_eq(v, v_g)) as u32;
            let m_t = u8x16_bitmask(u8x16_eq(v, v_t)) as u32;
            let m_bs = u8x16_bitmask(u8x16_eq(v, v_bs)) as u32;
            let m_u = u8x16_bitmask(u8x16_eq(v, v_u)) as u32;
            // Bigram matches inside the 16-byte lane, plus lane-15 boundary candidates.
            let mut cand = (m_g & (m_t >> 1)) | (m_bs & (m_u >> 1)) | ((m_g | m_bs) & 0x8000);
            while cand != 0 {
                let bit = cand.trailing_zeros() as usize;
                cand &= cand - 1;
                let pos = i + bit;
                if pos + 5 <= len {
                    let s = &buf[pos..pos + 5];
                    if is_gtc1_5(s) || is_handle_escape_5(s) {
                        return true;
                    }
                }
            }
            i += 16;
        }
    }

    let limit = len - 4;
    while i < limit {
        let b = buf[i];
        if (b == b'g' && is_gtc1_5(&buf[i..])) || (b == b'\\' && is_handle_escape_5(&buf[i..])) {
            return true;
        }
        i += 1;
    }
    false
}

/// Exact `HandleWatch.push(chunk)` parity across arbitrary chunk boundaries.
fn update_handle_watch(s: &mut Scanner, buf: &[u8]) {
    if s.may_hold_handles != 0 || buf.is_empty() {
        return;
    }
    let carry_len = (s.hw_carry_len as usize).min(4);
    let head = buf.len().min(4);
    if carry_len > 0 {
        let mut joined = [0u8; 8];
        joined[..carry_len].copy_from_slice(&s.hw_carry[..carry_len]);
        joined[carry_len..carry_len + head].copy_from_slice(&buf[..head]);
        if scan_handles_slice(&joined[..carry_len + head]) {
            s.may_hold_handles = 1;
            return;
        }
    }
    if scan_handles_slice(buf) {
        s.may_hold_handles = 1;
        return;
    }
    let total = carry_len + buf.len();
    let keep = total.min(4);
    let from_buf = keep.min(buf.len());
    let from_carry = keep - from_buf;
    let mut next = [0u8; 4];
    if from_carry > 0 {
        next[..from_carry].copy_from_slice(&s.hw_carry[carry_len - from_carry..carry_len]);
    }
    next[from_carry..keep].copy_from_slice(&buf[buf.len() - from_buf..]);
    s.hw_carry = next;
    s.hw_carry_len = keep as u8;
}

/// Exact `JsonValueCount.push` tail loop used once `syntax_err != SYNTAX_OK`.
fn scan_vc_tail(s: &mut Scanner, buf: &[u8], mut i: usize) {
    let len = buf.len();
    let mut in_string = s.vc_in_string != 0;
    let mut escaped = s.vc_escaped != 0;
    let mut values = s.vc_values;

    while i < len {
        if in_string {
            if escaped {
                escaped = false;
                i += 1;
                continue;
            }
            #[cfg(target_feature = "simd128")]
            unsafe {
                use core::arch::wasm32::*;
                let v_q = u8x16_splat(b'"');
                let v_bs = u8x16_splat(b'\\');
                while i + 16 <= len {
                    let v = v128_load(buf.as_ptr().add(i) as *const v128);
                    let m = u8x16_bitmask(v128_or(u8x16_eq(v, v_q), u8x16_eq(v, v_bs)));
                    if m != 0 {
                        i += m.trailing_zeros() as usize;
                        break;
                    }
                    i += 16;
                }
            }
            while i < len {
                let b = buf[i];
                i += 1;
                if b == b'\\' {
                    if i < len {
                        i += 1;
                    } else {
                        escaped = true;
                        break;
                    }
                } else if b == b'"' {
                    in_string = false;
                    break;
                }
            }
            continue;
        }
        let b = buf[i];
        i += 1;
        if b == b'"' {
            in_string = true;
        } else if b == b',' || b == b':' || b == b'[' || b == b'{' {
            values = values.wrapping_add(1);
        }
    }

    s.vc_in_string = in_string as u8;
    s.vc_escaped = escaped as u8;
    s.vc_values = values;
}

#[inline(always)]
fn record_member(s: &mut Scanner) -> bool {
    let cost = MEMBER_HELD_BYTES.saturating_add(2u64.saturating_mul(s.cur_key_utf16 as u64));
    s.held_bytes = s.held_bytes.saturating_add(cost);
    s.has_val_start = 0;
    if s.held_bytes > s.held_max {
        s.too_many_members = 1;
        return true;
    }
    unsafe {
        let count_ptr = MEMBER_COUNT.get();
        let idx = *count_ptr as usize;
        if idx >= MAX_MEMBERS_PER_PUSH {
            return false;
        }
        let mb = &mut *MEMBERS_BUF.get();
        let base = idx * MEMBER_U32S;
        mb[base] = s.cur_key_start;
        mb[base + 1] = s.cur_key_end;
        mb[base + 2] = s.cur_key_flags as u32;
        mb[base + 3] = s.cur_val_start;
        mb[base + 4] = s.cur_val_end;
        *count_ptr = (idx + 1) as u32;
    }
    true
}

#[no_mangle]
pub extern "C" fn input_ptr() -> *mut u8 {
    INPUT_BUF.get() as *mut u8
}

#[no_mangle]
pub extern "C" fn input_cap() -> u32 {
    BUF_SIZE as u32
}

#[no_mangle]
pub extern "C" fn state_ptr() -> *mut u8 {
    STATE.get() as *mut u8
}

#[no_mangle]
pub extern "C" fn state_size() -> u32 {
    size_of::<Scanner>() as u32
}

#[no_mangle]
pub extern "C" fn members_ptr() -> *const u32 {
    MEMBERS_BUF.get() as *const u32
}

#[no_mangle]
pub extern "C" fn get_member_count() -> u32 {
    unsafe { *MEMBER_COUNT.get() }
}

#[no_mangle]
pub extern "C" fn init_state(held_max_lo: u32, held_max_hi: u32) {
    unsafe {
        let s = &mut *STATE.get();
        *s = Scanner::zeroed();
        s.held_max = ((held_max_hi as u64) << 32) | (held_max_lo as u64);
        *MEMBER_COUNT.get() = 0;
    }
}

#[no_mangle]
pub extern "C" fn get_value_count() -> u32 {
    unsafe { (*STATE.get()).vc_values }
}

#[no_mangle]
pub extern "C" fn get_separators() -> u32 {
    unsafe { (*STATE.get()).separators }
}

#[no_mangle]
pub extern "C" fn get_escaped_key() -> u32 {
    unsafe { (*STATE.get()).escaped_key as u32 }
}

#[no_mangle]
pub extern "C" fn get_open() -> i32 {
    unsafe { (*STATE.get()).open_pos }
}

#[no_mangle]
pub extern "C" fn get_close() -> i32 {
    unsafe { (*STATE.get()).close_pos }
}

#[no_mangle]
pub extern "C" fn get_syntax_err() -> u32 {
    unsafe { (*STATE.get()).syntax_err as u32 }
}

#[no_mangle]
pub extern "C" fn get_flags() -> u32 {
    unsafe {
        let s = &*STATE.get();
        (s.root_is_object as u32)
            | ((s.too_many_members as u32) << 1)
            | ((s.has_lone_surrogate as u32) << 2)
            | ((s.may_hold_handles as u32) << 3)
            | ((s.escaped_key as u32) << 4)
            | ((s.root_done as u32) << 5)
            | ((s.has_special_number as u32) << 6)
    }
}

/// Processes `len` bytes placed at `input_ptr()`.
/// Returns live `JsonValueCount` (>= 0) on success, or negative `ERR_*` on contract violation.
/// Syntax/UTF-8/depth errors are latched in `syntax_err` while value counting & handle watch
/// continue across the remaining bytes to preserve exact `JsonValueCount` and `HandleWatch` parity.
#[no_mangle]
pub extern "C" fn push(len: u32) -> i32 {
    if len as usize > BUF_SIZE {
        return ERR_BAD_ARG;
    }
    unsafe {
        *MEMBER_COUNT.get() = 0;
        let s = &mut *STATE.get();
        let next_off = match s.offset.checked_add(len) {
            Some(v) if v <= MAX_OFFSET => v,
            _ => return ERR_OVERFLOW,
        };
        let buf = core::slice::from_raw_parts(INPUT_BUF.get() as *const u8, len as usize);
        update_handle_watch(s, buf);

        if s.syntax_err != SYNTAX_OK {
            scan_vc_tail(s, buf, 0);
            s.offset = next_off;
            return s.vc_values as i32;
        }

        let base_off = s.offset;
        let mut i: usize = 0;
        let blen = buf.len();

        while i < blen {
            let b = buf[i];
            match s.state {
                ST_STRING => {
                    let count_key_units = s.depth == 1 && s.str_is_key != 0;
                    while i < blen {
                        let c = buf[i];
                        if c >= 0x20 && c < 0x80 && c != b'"' && c != b'\\' {
                            if s.pending_high_surr != 0 {
                                s.has_lone_surrogate = 1;
                                s.pending_high_surr = 0;
                            }
                            #[cfg(target_feature = "simd128")]
                            if i + 16 <= blen {
                                use core::arch::wasm32::*;
                                let v_quote = u8x16_splat(b'"');
                                let v_bslash = u8x16_splat(b'\\');
                                let v_low = u8x16_splat(0x20);
                                let v_high = u8x16_splat(0x80);
                                let start_i = i;
                                while i + 16 <= blen {
                                    let v = v128_load(buf.as_ptr().add(i) as *const v128);
                                    let bad = v128_or(
                                        v128_or(u8x16_eq(v, v_quote), u8x16_eq(v, v_bslash)),
                                        v128_or(u8x16_lt(v, v_low), u8x16_ge(v, v_high)),
                                    );
                                    let mask = u8x16_bitmask(bad);
                                    if mask != 0 {
                                        i += mask.trailing_zeros() as usize;
                                        break;
                                    }
                                    i += 16;
                                }
                                if count_key_units {
                                    s.cur_key_utf16 =
                                        s.cur_key_utf16.wrapping_add((i - start_i) as u32);
                                }
                                continue;
                            }
                            if count_key_units {
                                s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                            }
                            i += 1;
                            continue;
                        }
                        if c == b'"' {
                            if s.pending_high_surr != 0 {
                                s.has_lone_surrogate = 1;
                                s.pending_high_surr = 0;
                            }
                            s.vc_in_string = 0;
                            let pos = base_off + i as u32;
                            if s.str_is_key != 0 {
                                if s.depth == 1 {
                                    s.cur_key_end = pos + 1;
                                    s.cur_key_flags =
                                        s.str_has_escape | (s.str_has_non_ascii << 1);
                                }
                                if s.str_has_escape != 0 {
                                    s.escaped_key = 1;
                                }
                                s.state = ST_OBJ_COLON;
                            } else {
                                if s.depth == 0 {
                                    s.root_done = 1;
                                } else if s.depth == 1 {
                                    s.cur_val_end = pos + 1;
                                }
                                s.state = ST_AFTER_VAL;
                            }
                            i += 1;
                            break;
                        }
                        if c == b'\\' {
                            s.str_has_escape = 1;
                            if i + 1 < blen {
                                let next = buf[i + 1];
                                if matches!(
                                    next,
                                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                                ) {
                                    if s.pending_high_surr != 0 {
                                        s.has_lone_surrogate = 1;
                                        s.pending_high_surr = 0;
                                    }
                                    if count_key_units {
                                        s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                                    }
                                    i += 2;
                                    continue;
                                }
                            }
                            s.vc_escaped = 1;
                            s.state = ST_STR_ESC;
                            i += 1;
                            break;
                        }
                        if c < 0x20 {
                            s.syntax_err = SYNTAX_INVALID_JSON;
                            break;
                        }
                        // Non-ASCII UTF-8 leading byte inside string.
                        if s.pending_high_surr != 0 {
                            s.has_lone_surrogate = 1;
                            s.pending_high_surr = 0;
                        }
                        s.str_has_non_ascii = 1;
                        // Fast inline validation for complete multi-byte UTF-8 runs inside `buf`
                        // (avoids per-character state-machine dispatch on CJK / non-ASCII payloads).
                        // Invalid continuation bytes fall through to the byte-by-byte UTF-8 states
                        // so `scan_vc_tail` resumes at the exact offending byte.
                        if (c >= 0xE1 && c <= 0xEC) || c == 0xEE || c == 0xEF {
                            if i + 3 <= blen
                                && (buf[i + 1] & 0xC0) == 0x80
                                && (buf[i + 2] & 0xC0) == 0x80
                            {
                                if count_key_units {
                                    s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                                }
                                i += 3;
                                continue;
                            }
                            if count_key_units {
                                s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                            }
                            s.state = ST_UTF8_2;
                        } else if c >= 0xC2 && c <= 0xDF {
                            if i + 2 <= blen && (buf[i + 1] & 0xC0) == 0x80 {
                                if count_key_units {
                                    s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                                }
                                i += 2;
                                continue;
                            }
                            if count_key_units {
                                s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                            }
                            s.state = ST_UTF8_1;
                        } else if c == 0xE0 {
                            if i + 3 <= blen
                                && (0xA0..=0xBF).contains(&buf[i + 1])
                                && (buf[i + 2] & 0xC0) == 0x80
                            {
                                if count_key_units {
                                    s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                                }
                                i += 3;
                                continue;
                            }
                            if count_key_units {
                                s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                            }
                            s.state = ST_UTF8_E0;
                        } else if c == 0xED {
                            if i + 3 <= blen
                                && (0x80..=0x9F).contains(&buf[i + 1])
                                && (buf[i + 2] & 0xC0) == 0x80
                            {
                                if count_key_units {
                                    s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                                }
                                i += 3;
                                continue;
                            }
                            if count_key_units {
                                s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                            }
                            s.state = ST_UTF8_ED;
                        } else if c >= 0xF1 && c <= 0xF3 {
                            if i + 4 <= blen
                                && (buf[i + 1] & 0xC0) == 0x80
                                && (buf[i + 2] & 0xC0) == 0x80
                                && (buf[i + 3] & 0xC0) == 0x80
                            {
                                if count_key_units {
                                    s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(2);
                                }
                                i += 4;
                                continue;
                            }
                            if count_key_units {
                                s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(2);
                            }
                            s.state = ST_UTF8_3;
                        } else if c == 0xF0 {
                            if i + 4 <= blen
                                && (0x90..=0xBF).contains(&buf[i + 1])
                                && (buf[i + 2] & 0xC0) == 0x80
                                && (buf[i + 3] & 0xC0) == 0x80
                            {
                                if count_key_units {
                                    s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(2);
                                }
                                i += 4;
                                continue;
                            }
                            if count_key_units {
                                s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(2);
                            }
                            s.state = ST_UTF8_F0;
                        } else if c == 0xF4 {
                            if i + 4 <= blen
                                && (0x80..=0x8F).contains(&buf[i + 1])
                                && (buf[i + 2] & 0xC0) == 0x80
                                && (buf[i + 3] & 0xC0) == 0x80
                            {
                                if count_key_units {
                                    s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(2);
                                }
                                i += 4;
                                continue;
                            }
                            if count_key_units {
                                s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(2);
                            }
                            s.state = ST_UTF8_F4;
                        } else {
                            s.syntax_err = SYNTAX_INVALID_UTF8;
                            break;
                        }
                        i += 1;
                        break;
                    }
                    if s.syntax_err != SYNTAX_OK {
                        break;
                    }
                    continue;
                }
                ST_STR_ESC => {
                    match b {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                            if s.pending_high_surr != 0 {
                                s.has_lone_surrogate = 1;
                                s.pending_high_surr = 0;
                            }
                            if s.depth == 1 && s.str_is_key != 0 {
                                s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                            }
                            s.vc_escaped = 0;
                            s.state = ST_STRING;
                            i += 1;
                        }
                        b'u' => {
                            s.vc_escaped = 0;
                            s.u_acc = 0;
                            s.state = ST_STR_U1;
                            i += 1;
                        }
                        _ => {
                            // Leave vc_escaped = 1 and i unchanged so scan_vc_tail consumes b as escaped.
                            s.syntax_err = SYNTAX_INVALID_JSON;
                            break;
                        }
                    }
                }
                ST_STR_U1 => {
                    let v = hex_val(b);
                    if v < 0 {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                    s.u_acc = (v as u16) << 12;
                    s.state = ST_STR_U2;
                    i += 1;
                }
                ST_STR_U2 => {
                    let v = hex_val(b);
                    if v < 0 {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                    s.u_acc |= (v as u16) << 8;
                    s.state = ST_STR_U3;
                    i += 1;
                }
                ST_STR_U3 => {
                    let v = hex_val(b);
                    if v < 0 {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                    s.u_acc |= (v as u16) << 4;
                    s.state = ST_STR_U4;
                    i += 1;
                }
                ST_STR_U4 => {
                    let v = hex_val(b);
                    if v < 0 {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                    let code = s.u_acc | (v as u16);
                    if s.pending_high_surr != 0 {
                        if (0xDC00..=0xDFFF).contains(&code) {
                            s.pending_high_surr = 0;
                        } else if (0xD800..=0xDBFF).contains(&code) {
                            s.has_lone_surrogate = 1;
                            s.pending_high_surr = 1;
                        } else {
                            s.has_lone_surrogate = 1;
                            s.pending_high_surr = 0;
                        }
                    } else if (0xD800..=0xDBFF).contains(&code) {
                        s.pending_high_surr = 1;
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        s.has_lone_surrogate = 1;
                    }
                    if s.depth == 1 && s.str_is_key != 0 {
                        s.cur_key_utf16 = s.cur_key_utf16.wrapping_add(1);
                    }
                    s.state = ST_STRING;
                    i += 1;
                }
                ST_UTF8_1 => {
                    if (b & 0xC0) != 0x80 {
                        s.syntax_err = SYNTAX_INVALID_UTF8;
                        break;
                    }
                    s.state = ST_STRING;
                    i += 1;
                }
                ST_UTF8_2 => {
                    if (b & 0xC0) != 0x80 {
                        s.syntax_err = SYNTAX_INVALID_UTF8;
                        break;
                    }
                    s.state = ST_UTF8_1;
                    i += 1;
                }
                ST_UTF8_3 => {
                    if (b & 0xC0) != 0x80 {
                        s.syntax_err = SYNTAX_INVALID_UTF8;
                        break;
                    }
                    s.state = ST_UTF8_2;
                    i += 1;
                }
                ST_UTF8_E0 => {
                    if !(0xA0..=0xBF).contains(&b) {
                        s.syntax_err = SYNTAX_INVALID_UTF8;
                        break;
                    }
                    s.state = ST_UTF8_1;
                    i += 1;
                }
                ST_UTF8_ED => {
                    if !(0x80..=0x9F).contains(&b) {
                        s.syntax_err = SYNTAX_INVALID_UTF8;
                        break;
                    }
                    s.state = ST_UTF8_1;
                    i += 1;
                }
                ST_UTF8_F0 => {
                    if !(0x90..=0xBF).contains(&b) {
                        s.syntax_err = SYNTAX_INVALID_UTF8;
                        break;
                    }
                    s.state = ST_UTF8_2;
                    i += 1;
                }
                ST_UTF8_F4 => {
                    if !(0x80..=0x8F).contains(&b) {
                        s.syntax_err = SYNTAX_INVALID_UTF8;
                        break;
                    }
                    s.state = ST_UTF8_2;
                    i += 1;
                }
                ST_VALUE | ST_ARR_FIRST => {
                    if is_ws(b) {
                        i += 1;
                        continue;
                    }
                    if s.state == ST_ARR_FIRST && b == b']' {
                        let pos = base_off + i as u32;
                        s.depth -= 1;
                        if s.depth == 0 {
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = pos + 1;
                        }
                        s.state = ST_AFTER_VAL;
                        i += 1;
                        continue;
                    }
                    let pos = base_off + i as u32;
                    if s.depth == 1 && s.root_is_object != 0 && s.has_val_start == 0 {
                        s.cur_val_start = pos;
                        s.has_val_start = 1;
                    }
                    match b {
                        b'{' => {
                            if (s.depth as usize) >= MAX_DEPTH {
                                s.syntax_err = SYNTAX_MAX_DEPTH;
                                break;
                            }
                            if s.depth == 0 {
                                s.root_is_object = 1;
                                s.open_pos = pos as i32;
                            }
                            s.stack[s.depth as usize] = 1;
                            s.depth += 1;
                            s.vc_values = s.vc_values.wrapping_add(1);
                            s.state = ST_OBJ_FIRST;
                            i += 1;
                        }
                        b'[' => {
                            if (s.depth as usize) >= MAX_DEPTH {
                                s.syntax_err = SYNTAX_MAX_DEPTH;
                                break;
                            }
                            s.stack[s.depth as usize] = 0;
                            s.depth += 1;
                            s.vc_values = s.vc_values.wrapping_add(1);
                            s.state = ST_ARR_FIRST;
                            i += 1;
                        }
                        b'"' => {
                            s.str_is_key = 0;
                            s.str_has_escape = 0;
                            s.str_has_non_ascii = 0;
                            s.pending_high_surr = 0;
                            s.vc_in_string = 1;
                            s.vc_escaped = 0;
                            s.state = ST_STRING;
                            i += 1;
                        }
                        b'-' => {
                            s.num_digits = 0;
                            s.state = ST_NUM_MINUS;
                            i += 1;
                        }
                        b'0' => {
                            s.num_digits = 1;
                            s.state = ST_NUM_ZERO;
                            i += 1;
                        }
                        b'1'..=b'9' => {
                            s.num_digits = 1;
                            s.state = ST_NUM_INT;
                            i += 1;
                        }
                        b't' => {
                            s.state = ST_TRUE_1;
                            i += 1;
                        }
                        b'f' => {
                            s.state = ST_FALSE_1;
                            i += 1;
                        }
                        b'n' => {
                            s.state = ST_NULL_1;
                            i += 1;
                        }
                        _ => {
                            s.syntax_err = SYNTAX_INVALID_JSON;
                            break;
                        }
                    }
                }
                ST_OBJ_FIRST => {
                    if is_ws(b) {
                        i += 1;
                        continue;
                    }
                    if b == b'}' {
                        let pos = base_off + i as u32;
                        s.depth -= 1;
                        if s.depth == 0 {
                            s.close_pos = pos as i32;
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = pos + 1;
                        }
                        s.state = ST_AFTER_VAL;
                        i += 1;
                    } else if b == b'"' {
                        if s.depth == 1 {
                            s.cur_key_start = base_off + i as u32;
                            s.cur_key_utf16 = 0;
                        }
                        s.str_is_key = 1;
                        s.str_has_escape = 0;
                        s.str_has_non_ascii = 0;
                        s.pending_high_surr = 0;
                        s.vc_in_string = 1;
                        s.vc_escaped = 0;
                        s.state = ST_STRING;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_OBJ_KEY => {
                    if is_ws(b) {
                        i += 1;
                        continue;
                    }
                    if b == b'"' {
                        if s.depth == 1 {
                            s.cur_key_start = base_off + i as u32;
                            s.cur_key_utf16 = 0;
                        }
                        s.str_is_key = 1;
                        s.str_has_escape = 0;
                        s.str_has_non_ascii = 0;
                        s.pending_high_surr = 0;
                        s.vc_in_string = 1;
                        s.vc_escaped = 0;
                        s.state = ST_STRING;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_OBJ_COLON => {
                    if is_ws(b) {
                        i += 1;
                        continue;
                    }
                    if b == b':' {
                        s.vc_values = s.vc_values.wrapping_add(1);
                        s.separators = s.separators.wrapping_add(1);
                        s.state = ST_VALUE;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_AFTER_VAL => {
                    if is_ws(b) {
                        i += 1;
                        continue;
                    }
                    if s.depth == 0 {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                    let in_obj = s.stack[(s.depth - 1) as usize] == 1;
                    if b == b',' {
                        if s.depth == 1 && in_obj && !record_member(s) {
                            return ERR_MEMBER_OVERFLOW;
                        }
                        s.vc_values = s.vc_values.wrapping_add(1);
                        s.state = if in_obj { ST_OBJ_KEY } else { ST_VALUE };
                        i += 1;
                    } else if b == b'}' && in_obj {
                        let pos = base_off + i as u32;
                        if s.depth == 1 && !record_member(s) {
                            return ERR_MEMBER_OVERFLOW;
                        }
                        s.depth -= 1;
                        if s.depth == 0 {
                            s.close_pos = pos as i32;
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = pos + 1;
                        }
                        s.state = ST_AFTER_VAL;
                        i += 1;
                    } else if b == b']' && !in_obj {
                        let pos = base_off + i as u32;
                        s.depth -= 1;
                        if s.depth == 0 {
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = pos + 1;
                        }
                        s.state = ST_AFTER_VAL;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_NUM_MINUS => {
                    if b == b'0' {
                        // `-0` is a float (-0.0) in serde_json, never a bigint.
                        s.has_special_number = 1;
                        s.num_digits = 1;
                        s.state = ST_NUM_ZERO;
                        i += 1;
                    } else if (b'1'..=b'9').contains(&b) {
                        s.num_digits = 1;
                        s.state = ST_NUM_INT;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_NUM_ZERO => {
                    if b == b'.' {
                        s.has_special_number = 1;
                        s.state = ST_NUM_DOT;
                        i += 1;
                    } else if b == b'e' || b == b'E' {
                        s.has_special_number = 1;
                        s.state = ST_NUM_EXP;
                        i += 1;
                    } else {
                        if s.depth == 0 {
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = base_off + i as u32;
                        }
                        s.state = ST_AFTER_VAL;
                    }
                }
                ST_NUM_INT => {
                    if (b'0'..=b'9').contains(&b) {
                        if s.num_digits < 16 {
                            s.num_digits += 1;
                        }
                        if s.num_digits >= 16 {
                            s.has_special_number = 1;
                        }
                        i += 1;
                    } else if b == b'.' {
                        s.has_special_number = 1;
                        s.state = ST_NUM_DOT;
                        i += 1;
                    } else if b == b'e' || b == b'E' {
                        s.has_special_number = 1;
                        s.state = ST_NUM_EXP;
                        i += 1;
                    } else {
                        if s.depth == 0 {
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = base_off + i as u32;
                        }
                        s.state = ST_AFTER_VAL;
                    }
                }
                ST_NUM_DOT => {
                    if (b'0'..=b'9').contains(&b) {
                        s.state = ST_NUM_FRAC;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_NUM_FRAC => {
                    if (b'0'..=b'9').contains(&b) {
                        i += 1;
                    } else if b == b'e' || b == b'E' {
                        s.state = ST_NUM_EXP;
                        i += 1;
                    } else {
                        if s.depth == 0 {
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = base_off + i as u32;
                        }
                        s.state = ST_AFTER_VAL;
                    }
                }
                ST_NUM_EXP => {
                    if b == b'+' || b == b'-' {
                        s.state = ST_NUM_EXPSIGN;
                        i += 1;
                    } else if (b'0'..=b'9').contains(&b) {
                        s.state = ST_NUM_EXPDIG;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_NUM_EXPSIGN => {
                    if (b'0'..=b'9').contains(&b) {
                        s.state = ST_NUM_EXPDIG;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_NUM_EXPDIG => {
                    if (b'0'..=b'9').contains(&b) {
                        i += 1;
                    } else {
                        if s.depth == 0 {
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = base_off + i as u32;
                        }
                        s.state = ST_AFTER_VAL;
                    }
                }
                ST_TRUE_1 => {
                    if b == b'r' {
                        s.state = ST_TRUE_2;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_TRUE_2 => {
                    if b == b'u' {
                        s.state = ST_TRUE_3;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_TRUE_3 => {
                    if b == b'e' {
                        if s.depth == 0 {
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = base_off + i as u32 + 1;
                        }
                        s.state = ST_AFTER_VAL;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_FALSE_1 => {
                    if b == b'a' {
                        s.state = ST_FALSE_2;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_FALSE_2 => {
                    if b == b'l' {
                        s.state = ST_FALSE_3;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_FALSE_3 => {
                    if b == b's' {
                        s.state = ST_FALSE_4;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_FALSE_4 => {
                    if b == b'e' {
                        if s.depth == 0 {
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = base_off + i as u32 + 1;
                        }
                        s.state = ST_AFTER_VAL;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_NULL_1 => {
                    if b == b'u' {
                        s.state = ST_NULL_2;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_NULL_2 => {
                    if b == b'l' {
                        s.state = ST_NULL_3;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                ST_NULL_3 => {
                    if b == b'l' {
                        if s.depth == 0 {
                            s.root_done = 1;
                        } else if s.depth == 1 {
                            s.cur_val_end = base_off + i as u32 + 1;
                        }
                        s.state = ST_AFTER_VAL;
                        i += 1;
                    } else {
                        s.syntax_err = SYNTAX_INVALID_JSON;
                        break;
                    }
                }
                _ => {
                    s.syntax_err = SYNTAX_INVALID_JSON;
                    break;
                }
            }
        }

        if s.syntax_err != SYNTAX_OK && i < blen {
            scan_vc_tail(s, buf, i);
        }

        s.offset = next_off;
        s.vc_values as i32
    }
}

/// Finalizes the scan at EOF.
/// Returns 0 on valid RFC 8259 + UTF-8 JSON (up to SERDE_MAX_DEPTH), or positive syntax_err code
/// (1 = invalid JSON, 2 = invalid UTF-8, 3 = recursion limit exceeded).
#[no_mangle]
pub extern "C" fn finish() -> i32 {
    unsafe {
        let s = &mut *STATE.get();
        if s.syntax_err != SYNTAX_OK {
            return s.syntax_err as i32;
        }
        // A top-level root number terminated directly by EOF (no trailing whitespace).
        if s.depth == 0
            && (s.state == ST_NUM_ZERO
                || s.state == ST_NUM_INT
                || s.state == ST_NUM_FRAC
                || s.state == ST_NUM_EXPDIG)
        {
            s.root_done = 1;
            s.state = ST_AFTER_VAL;
        }
        if s.root_done == 0 || s.depth != 0 || s.state != ST_AFTER_VAL {
            // Truncated mid-UTF-8 multi-byte sequence inside a string reports invalid UTF-8.
            if matches!(
                s.state,
                ST_UTF8_1
                    | ST_UTF8_2
                    | ST_UTF8_3
                    | ST_UTF8_E0
                    | ST_UTF8_ED
                    | ST_UTF8_F0
                    | ST_UTF8_F4
            ) {
                s.syntax_err = SYNTAX_INVALID_UTF8;
            } else {
                s.syntax_err = SYNTAX_INVALID_JSON;
            }
            return s.syntax_err as i32;
        }
        0
    }
}
