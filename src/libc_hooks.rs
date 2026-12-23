//! Minimal Bionic-libc + Linux-syscall bridge.
//!
//! Philosophy (solver-first): never crash the experiment for a boring
//! import. Known functions are implemented for real; everything else is a
//! logged, warn-once stub returning 0. Anti-debug surfaces (`ptrace`,
//! `/proc/self/maps`, `TracerPid`) are fed boring clean answers so protected
//! libraries take their "not debugged" path and keep going.

use std::io::Write as _;

use unicorn_engine::Unicorn;
use unicorn_engine::unicorn_const::RegisterARM64;

use crate::emulator::{
    FakeFile, Shared, gm_read, gm_read_cstr, gm_read_u64, gm_write, gm_write_u64,
};
use crate::memory::{BINARY_BASE, HEAP_SIZE};

// ---------------------------------------------------------------------------
// Small guest-memory helpers

fn alloc_bytes(uc: &mut Unicorn<'_, ()>, sh: &mut Shared, data: &[u8]) -> u64 {
    let size = data.len().max(16);
    let ptr = sh.heap.alloc(size, 16);
    if ptr != 0 {
        let payload: &[u8] = if data.is_empty() {
            &vec![0u8; size]
        } else {
            data
        };
        let _ = gm_write(uc, ptr, payload);
    }
    ptr
}

fn alloc_cstr(uc: &mut Unicorn<'_, ()>, sh: &mut Shared, s: &str) -> u64 {
    let mut data = s.as_bytes().to_vec();
    data.push(0);
    alloc_bytes(uc, sh, &data)
}

/// Raw bytes of a guest C string (no UTF-8 lossy conversion).
fn guest_bytes(uc: &Unicorn<'_, ()>, addr: u64, cap: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut off = 0u64;
    loop {
        if out.len() >= cap {
            break;
        }
        match uc.mem_read_as_vec(addr + off, 256) {
            Ok(chunk) => {
                if let Some(nul) = chunk.iter().position(|&b| b == 0) {
                    out.extend_from_slice(&chunk[..nul]);
                    break;
                }
                out.extend_from_slice(&chunk);
                off += 256;
            }
            Err(_) => break,
        }
    }
    out
}

fn guest_strlen(uc: &Unicorn<'_, ()>, addr: u64) -> usize {
    guest_bytes(uc, addr, 1 << 20).len()
}

fn regs_of(uc: &Unicorn<'_, ()>) -> [u64; 8] {
    crate::emulator::regs8(uc)
}

fn fp_args(uc: &Unicorn<'_, ()>) -> Vec<f64> {
    let mut out = Vec::with_capacity(8);
    for i in 0..8 {
        let bits = uc.reg_read(crate::emulator::reg_d(i)).unwrap_or(0);
        out.push(f64::from_bits(bits));
    }
    out
}

fn stop_guest(uc: &mut Unicorn<'_, ()>, sh: &mut Shared, reason: String) {
    sh.stop_requested = true;
    sh.stopped_reason = Some(reason);
    let _ = uc.emu_stop();
}

fn print_stdout(bytes: &[u8]) {
    let mut so = std::io::stdout().lock();
    let _ = so.write_all(bytes);
    let _ = so.flush();
}

fn print_stderr(bytes: &[u8]) {
    let mut se = std::io::stderr().lock();
    let _ = se.write_all(bytes);
    let _ = se.flush();
}

// ---------------------------------------------------------------------------
// printf-style formatting over guest memory

struct FmtSpec {
    minus: bool,
    zero: bool,
    plus: bool,
    space: bool,
    width: Option<usize>,
    prec: Option<usize>,
    len_mod: &'static str, // "", "hh", "h", "l", "ll", "z", "j", "t"
    conv: char,
}

fn apply_width(s: String, spec: &FmtSpec, numeric: bool) -> String {
    let Some(w) = spec.width else { return s };
    if s.chars().count() >= w {
        return s;
    }
    let pad = w - s.chars().count();
    if spec.minus {
        format!("{s}{}", " ".repeat(pad))
    } else if spec.zero && numeric {
        // Zeros go after a sign / 0x prefix.
        let (prefix, rest) =
            if let Some(r) = s.strip_prefix("-0x").or_else(|| s.strip_prefix("-0X")) {
                (format!("-0x{}", &s[3..4.min(s.len())]), r.to_string())
            } else if s.starts_with('-') || s.starts_with('+') || s.starts_with(' ') {
                (s[..1].to_string(), s[1..].to_string())
            } else if s.starts_with("0x") || s.starts_with("0X") {
                (s[..2].to_string(), s[2..].to_string())
            } else {
                (String::new(), s.clone())
            };
        format!("{prefix}{}{rest}", "0".repeat(pad))
    } else {
        format!("{}{s}", " ".repeat(pad))
    }
}

/// Format a guest printf format string. `int_args` are the integer/pointer
/// varargs (X2.. style, already sliced by the caller), `%f` consumes FP args.
pub fn format_guest(uc: &Unicorn<'_, ()>, fmt: &str, int_args: &[u64], fp_args: &[f64]) -> String {
    let chars: Vec<char> = fmt.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    let mut next_int = 0usize;
    let mut next_fp = 0usize;
    let take_int = |next: &mut usize| -> u64 {
        let v = int_args.get(*next).copied().unwrap_or(0);
        *next += 1;
        v
    };
    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            break;
        }
        if chars[i] == '%' {
            out.push('%');
            i += 1;
            continue;
        }
        let mut spec = FmtSpec {
            minus: false,
            zero: false,
            plus: false,
            space: false,
            width: None,
            prec: None,
            len_mod: "",
            conv: '?',
        };
        // flags
        while i < chars.len() && matches!(chars[i], '-' | '0' | '+' | ' ' | '#') {
            match chars[i] {
                '-' => spec.minus = true,
                '0' => spec.zero = true,
                '+' => spec.plus = true,
                ' ' => spec.space = true,
                _ => {}
            }
            i += 1;
        }
        // width (literal or *)
        if i < chars.len() && chars[i] == '*' {
            spec.width = Some(take_int(&mut next_int) as usize);
            i += 1;
        } else {
            let mut w = String::new();
            while i < chars.len() && chars[i].is_ascii_digit() {
                w.push(chars[i]);
                i += 1;
            }
            if !w.is_empty() {
                spec.width = w.parse().ok();
            }
        }
        // precision
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            if i < chars.len() && chars[i] == '*' {
                spec.prec = Some(take_int(&mut next_int) as usize);
                i += 1;
            } else {
                let mut p = String::new();
                while i < chars.len() && chars[i].is_ascii_digit() {
                    p.push(chars[i]);
                    i += 1;
                }
                spec.prec = Some(if p.is_empty() {
                    0
                } else {
                    p.parse().unwrap_or(0)
                });
            }
        }
        // length modifier
        let mut lm = String::new();
        while i < chars.len() && matches!(chars[i], 'h' | 'l' | 'j' | 'z' | 't' | 'L') {
            lm.push(chars[i]);
            i += 1;
        }
        spec.len_mod = match lm.as_str() {
            "hh" => "hh",
            "h" => "h",
            "ll" => "ll",
            "l" => "l",
            "z" => "z",
            "j" => "j",
            "t" => "t",
            _ => "",
        };
        if i >= chars.len() {
            break;
        }
        spec.conv = chars[i];
        i += 1;
        let rendered: String = match spec.conv {
            's' => {
                let ptr = take_int(&mut next_int);
                if ptr == 0 {
                    "(null)".to_string()
                } else {
                    let mut s = gm_read_cstr(uc, ptr);
                    if let Some(p) = spec.prec {
                        s = s.chars().take(p).collect();
                    }
                    s
                }
            }
            'c' => {
                let v = take_int(&mut next_int);
                char::from_u32((v & 0xff) as u32)
                    .unwrap_or('\u{fffd}')
                    .to_string()
            }
            'd' | 'i' => {
                let raw = take_int(&mut next_int);
                let v: i64 = match spec.len_mod {
                    "hh" => raw as u8 as i8 as i64,
                    "h" => raw as u16 as i16 as i64,
                    "l" | "ll" | "z" | "j" | "t" => raw as i64,
                    _ => raw as u32 as i32 as i64,
                };
                let mut digits = v.unsigned_abs().to_string();
                if let Some(p) = spec.prec {
                    while digits.len() < p {
                        digits.insert(0, '0');
                    }
                    if p == 0 && v == 0 {
                        digits.clear();
                    }
                }
                let sign = if v < 0 {
                    "-"
                } else if spec.plus {
                    "+"
                } else if spec.space {
                    " "
                } else {
                    ""
                };
                format!("{sign}{digits}")
            }
            'u' | 'x' | 'X' | 'o' => {
                let raw = take_int(&mut next_int);
                let v: u64 = match spec.len_mod {
                    "hh" => raw as u8 as u64,
                    "h" => raw as u16 as u64,
                    "l" | "ll" | "z" | "j" | "t" => raw,
                    _ => raw as u32 as u64,
                };
                let mut digits = match spec.conv {
                    'x' => format!("{v:x}"),
                    'X' => format!("{v:X}"),
                    'o' => format!("{v:o}"),
                    _ => v.to_string(),
                };
                if let Some(p) = spec.prec {
                    while digits.len() < p {
                        digits.insert(0, '0');
                    }
                    if p == 0 && v == 0 {
                        digits.clear();
                    }
                }
                digits
            }
            'p' => {
                let v = take_int(&mut next_int);
                if v == 0 {
                    "(nil)".to_string()
                } else {
                    format!("{v:#x}")
                }
            }
            'f' | 'F' | 'e' | 'E' | 'g' | 'G' => {
                let v = fp_args.get(next_fp).copied().unwrap_or(0.0);
                next_fp += 1;
                let prec = spec.prec.unwrap_or(6);
                let mut s = match spec.conv {
                    'e' | 'E' => {
                        let base = format!("{v:.prec$e}");
                        if spec.conv == 'E' {
                            base.to_uppercase()
                        } else {
                            base
                        }
                    }
                    'g' | 'G' => {
                        let mut s = format!("{v:.prec$}");
                        if let Some(dot) = s.rfind('.') {
                            while s.ends_with('0') {
                                s.pop();
                            }
                            if s.ends_with('.') && dot + 1 == s.len() {
                                // keep a bare integer for %g
                                s.pop();
                            }
                        }
                        if spec.conv == 'G' {
                            s.to_uppercase()
                        } else {
                            s
                        }
                    }
                    _ => format!("{v:.prec$}"),
                };
                if spec.plus && !s.starts_with('-') {
                    s.insert(0, '+');
                } else if spec.space && !s.starts_with('-') {
                    s.insert(0, ' ');
                }
                s
            }
            other => {
                let _ = take_int(&mut next_int);
                format!("%{other}")
            }
        };
        let numeric = matches!(
            spec.conv,
            'd' | 'i' | 'u' | 'x' | 'X' | 'o' | 'p' | 'f' | 'F' | 'e' | 'E' | 'g' | 'G'
        );
        // For strings zero-padding degrades to spaces.
        let mut spec2 = FmtSpec { ..spec };
        if !numeric {
            spec2.zero = false;
        }
        out.push_str(&apply_width(rendered, &spec2, numeric));
    }
    out
}

fn format_from(uc: &Unicorn<'_, ()>, fmt_addr: u64, int_start: usize) -> String {
    let fmt = gm_read_cstr(uc, fmt_addr);
    let a = regs_of(uc);
    let ints: Vec<u64> = if int_start < 8 {
        a[int_start..].to_vec()
    } else {
        Vec::new()
    };
    format_guest(uc, &fmt, &ints, &fp_args(uc))
}

/// Best-effort va_list: read the first qwords at the va_list pointer.
fn va_ints(uc: &Unicorn<'_, ()>, va_ptr: u64, n: usize) -> Vec<u64> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n as u64 {
        let mut b = [0u8; 8];
        let _ = uc.mem_read(va_ptr + i * 8, &mut b);
        out.push(u64::from_le_bytes(b));
    }
    out
}

// ---------------------------------------------------------------------------
// Fake files

fn dummy_maps() -> Vec<u8> {
    format!(
        "{BINARY_BASE:08x}-{b1:08x} r-xp 00000000 00:00 0                          /data/app/ohmyso/lib/libohmyso.so\n\
         {HEAP:08x}-{h1:08x} rw-p 00000000 00:00 0\n\
         {STACK:08x}-{s1:08x} rw-p 00000000 00:00 0                                  [stack]\n\
         7ff000000000-7ff000100000 rw-p 00000000 00:00 0                          [vdso]\n",
        b1 = BINARY_BASE + 0x100000,
        HEAP = crate::memory::HEAP_BASE,
        h1 = crate::memory::HEAP_BASE + 0x100000,
        STACK = crate::memory::STACK_BASE,
        s1 = crate::memory::STACK_BASE + 0x10000,
    )
    .into_bytes()
}

fn dummy_status() -> Vec<u8> {
    b"Name:\tohmyso\nUmask:\t0022\nState:\tR (running)\nTgid:\t4242\nNgid:\t0\nPid:\t4242\nPPid:\t1\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nFDSize:\t64\nThreads:\t1\nVmPeak:\t   12345 kB\n".to_vec()
}

/// Plausible non-emulator Android property values. `ro.kernel.qemu` is
/// deliberately empty: half the anti-emulator checks in the wild look for it.
fn system_property_value(key: &str) -> Option<&'static str> {
    Some(match key {
        "ro.kernel.qemu" => "",
        "ro.build.fingerprint" => {
            "google/panther/panther:14/UP1A.231105.003/11010446:user/release-keys"
        }
        "ro.build.id" => "UP1A.231105.003",
        "ro.build.version.sdk" => "34",
        "ro.build.version.release" => "14",
        "ro.build.type" => "user",
        "ro.build.tags" => "release-keys",
        "ro.product.manufacturer" => "Google",
        "ro.product.brand" => "google",
        "ro.product.model" => "Pixel 8",
        "ro.product.device" | "ro.product.name" => "panther",
        "ro.hardware" => "panther",
        "ro.board.platform" => "tensor3",
        "ro.soc.manufacturer" => "Google",
        "ro.soc.model" => "Tensor G3",
        "ro.bootloader" => "panther-1.0",
        "gsm.version.baseband" => "g5300i-240425-230708-B-11792824",
        _ => return None,
    })
}

/// Resolve a guest path to file content: `/proc/self/*` dummies first, then
/// `$OHMYSO_FS_ROOT/<path>` on the host (solver-supplied fixtures).
fn resolve_content(path: &str) -> Option<Vec<u8>> {
    if path.contains("/proc/self/maps") {
        return Some(dummy_maps());
    }
    if path.contains("/proc/self/status") {
        return Some(dummy_status());
    }
    if path.contains("/proc/self/cmdline") {
        return Some(b"ohmyso\0".to_vec());
    }
    if path.contains("/proc/self/stat") && !path.contains("status") {
        return Some(b"4242 (ohmyso) R 1 4242 4242 0 -1 4194560 100 0 0 0 0 0 0 0 20 0 1 0 0 0 0 0 0 0 0 0 0 0\n".to_vec());
    }
    if path.contains("/proc/self/exe") {
        return Some(b"/data/app/ohmyso/lib/libohmyso.so\0".to_vec());
    }
    if path.starts_with("/proc/") {
        return Some(Vec::new());
    }
    if let Ok(root) = std::env::var("OHMYSO_FS_ROOT") {
        if !root.is_empty() {
            let rel = path.trim_start_matches('/');
            let host = std::path::Path::new(&root).join(rel);
            if let Ok(data) = std::fs::read(&host) {
                return Some(data);
            }
        }
    }
    None
}

fn open_fake(sh: &mut Shared, path: &str, writable: bool, create: bool) -> Option<i64> {
    let data = match resolve_content(path) {
        Some(d) => {
            if writable && (path.contains("w") || path.contains("a")) {
                d
            } else if create && resolve_content(path).is_none() {
                Vec::new()
            } else {
                d
            }
        }
        None => {
            if create || writable {
                Vec::new()
            } else {
                return None;
            }
        }
    };
    let fd = sh.next_fd;
    sh.next_fd += 1;
    sh.fds.insert(fd, FakeFile::new(data, writable));
    Some(fd)
}

fn file_fd_of(uc: &Unicorn<'_, ()>, file_ptr: u64) -> i64 {
    if file_ptr == 0 {
        return -1;
    }
    let mut b = [0u8; 8];
    if uc.mem_read(file_ptr, &mut b).is_err() {
        return -1;
    }
    i64::from_le_bytes(b)
}

fn make_file_ptr(uc: &mut Unicorn<'_, ()>, sh: &mut Shared, fd: i64) -> u64 {
    let ptr = sh.heap.alloc(16, 8);
    if ptr != 0 {
        let _ = uc.mem_write(ptr, &fd.to_le_bytes());
    }
    ptr
}

// ---------------------------------------------------------------------------
// Time helpers

fn now_unix() -> (i64, i64) {
    use std::time::{SystemTime, UNIX_EPOCH};
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos() as i64),
        Err(_) => (0, 0),
    }
}

fn write_timespec(uc: &mut Unicorn<'_, ()>, sh: &Shared, clk: u64, ptr: u64) {
    if ptr == 0 {
        return;
    }
    let (sec, nsec) = if clk == 1 {
        // CLOCK_MONOTONIC
        let d = sh.started.elapsed();
        (d.as_secs() as i64, d.subsec_nanos() as i64)
    } else {
        now_unix()
    };
    let _ = uc.mem_write(ptr, &sec.to_le_bytes());
    let _ = uc.mem_write(ptr + 8, &nsec.to_le_bytes());
}

fn write_timeval(uc: &mut Unicorn<'_, ()>, ptr: u64) {
    if ptr == 0 {
        return;
    }
    let (sec, nsec) = now_unix();
    let _ = uc.mem_write(ptr, &sec.to_le_bytes());
    let _ = uc.mem_write(ptr + 8, &(nsec / 1000).to_le_bytes());
}

/// Days-from-civil inverse (Howard Hinnant's algorithm) for gmtime/localtime.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn fill_tm(uc: &mut Unicorn<'_, ()>, ptr: u64, epoch_secs: i64) {
    if ptr == 0 {
        return;
    }
    let days = epoch_secs.div_euclid(86_400);
    let secs = epoch_secs.rem_euclid(86_400);
    let (year, month, mday) = civil_from_days(days);
    let wday = (days + 4).rem_euclid(7) as i32; // 1970-01-01 was Thursday
    let vals: [i32; 9] = [
        (secs % 60) as i32,
        ((secs / 60) % 60) as i32,
        (secs / 3600) as i32,
        mday as i32,
        (month - 1) as i32,
        (year - 1900) as i32,
        wday,
        0, // yday (unused by most checks)
        0, // isdst
    ];
    for (i, v) in vals.iter().enumerate() {
        let _ = uc.mem_write(ptr + (i * 4) as u64, &v.to_le_bytes());
    }
    let _ = uc.mem_write(ptr + 36, &0i64.to_le_bytes()); // gmtoff
    let _ = uc.mem_write(ptr + 44, &0u64.to_le_bytes()); // zone
}

// ---------------------------------------------------------------------------
// Core memory/string primitives (shared by _chk variants)

fn do_memcpy(uc: &mut Unicorn<'_, ()>, dst: u64, src: u64, n: u64) -> u64 {
    if dst != 0 && src != 0 && n > 0 && n <= (64 << 20) {
        if let Ok(data) = gm_read(uc, src, n as usize) {
            let _ = gm_write(uc, dst, &data);
        }
    }
    dst
}

fn do_memset(uc: &mut Unicorn<'_, ()>, dst: u64, val: u8, n: u64) -> u64 {
    if dst != 0 && n > 0 && n <= (64 << 20) {
        let _ = gm_write(uc, dst, &vec![val; n as usize]);
    }
    dst
}

/// Smallest prime >= n (libc++ `__next_prime`). Trial division is plenty
/// for hash-table sizes encountered in constructors.
fn next_prime(mut n: u64) -> u64 {
    if n <= 2 {
        return 2;
    }
    if n % 2 == 0 {
        n += 1;
    }
    loop {
        let mut d: u64 = 3;
        let mut is_prime = true;
        while d <= n / d {
            if n % d == 0 {
                is_prime = false;
                break;
            }
            d += 2;
        }
        if is_prime {
            return n;
        }
        n += 2;
        if n < 3 {
            return 3;
        }
    }
}

fn parse_int(s: &str, base: u32) -> (i64, usize) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() && (bytes[i] as char).is_whitespace() {
        i += 1;
    }
    let start_digits = i;
    let neg = if i < bytes.len() && (bytes[i] == b'-' || bytes[i] == b'+') {
        let n = bytes[i] == b'-';
        i += 1;
        n
    } else {
        false
    };
    let mut radix = base;
    if radix == 0 || radix == 16 {
        if i + 1 < bytes.len() && bytes[i] == b'0' && (bytes[i + 1] == b'x' || bytes[i + 1] == b'X')
        {
            if radix == 0 {
                radix = 16;
                i += 2;
            }
        } else if radix == 0 && i < bytes.len() && bytes[i] == b'0' {
            radix = 8;
        } else if radix == 0 {
            radix = 10;
        }
    }
    let digits_start = i;
    let mut val: i128 = 0;
    while i < bytes.len() {
        let c = bytes[i] as char;
        match c.to_digit(radix) {
            Some(d) => {
                val = val.saturating_mul(radix as i128).saturating_add(d as i128);
                i += 1;
            }
            None => break,
        }
    }
    if i == digits_start {
        return (0, 0);
    }
    let _ = start_digits;
    ((if neg { -val } else { val }) as i64, i)
}

// ---------------------------------------------------------------------------
// Math helpers (double domain; `f` suffixed variants read/write S regs)

const MATH_NAMES: &[&str] = &[
    "fabs",
    "sqrt",
    "pow",
    "exp",
    "exp2",
    "log",
    "log2",
    "log10",
    "sin",
    "cos",
    "tan",
    "asin",
    "acos",
    "atan",
    "atan2",
    "sinh",
    "cosh",
    "tanh",
    "fmod",
    "remainder",
    "hypot",
    "floor",
    "ceil",
    "round",
    "trunc",
    "nearbyint",
    "rint",
    "fdim",
    "fma",
];

/// Known-but-stubbed imports: each returns safely (`0` or `-1`) so no real
/// `.so` can crash ohmyso on a missing implementation. Kept as a slice so the
/// compiler emits a binary search.
const STUB_IMPORTS: &[&str] = &[
    // socket
    "accept", "accept4", "bind", "connect", "freeaddrinfo", "getaddrinfo",
    "getnameinfo", "getpeername", "getsockname", "getsockopt", "inet_addr",
    "inet_ntoa", "inet_ntop", "inet_pton", "listen", "recv", "recvfrom",
    "send", "sendto", "setsockopt", "shutdown", "socket",
    // epoll
    "epoll_create1", "epoll_ctl", "epoll_pwait", "epoll_wait",
    // semaphore
    "sem_destroy", "sem_getvalue", "sem_init", "sem_post", "sem_trywait",
    "sem_timedwait", "sem_wait",
    // misc libc
    "clock_nanosleep", "daemon", "dup", "dup2", "eventfd", "fdatasync", "flock",
    "fsync", "getitimer", "getprotobyname", "getservbyname", "inotify_add_watch",
    "inotify_init1", "inotify_rm_watch", "pipe", "pipe2", "poll", "ppoll",
    "realpath", "select", "setitimer", "strsignal", "sync", "timer_create",
    "timer_delete", "timer_getoverrun", "timer_gettime", "timer_settime",
    // openssl / ssl
    "ERR_error_string", "ERR_get_error", "OPENSSL_init_crypto",
    "OPENSSL_init_ssl", "OpenSSL_add_all_algorithms", "SSL_accept",
    "SSL_connect", "SSL_CTX_free", "SSL_CTX_load_verify_locations",
    "SSL_CTX_new", "SSL_CTX_set_default_verify_paths", "SSL_CTX_set_verify",
    "SSL_CTX_use_certificate_file", "SSL_CTX_use_PrivateKey_file", "SSL_free",
    "SSL_get_error", "SSL_get_fd", "SSL_library_init", "SSL_load_error_strings",
    "SSL_new", "SSL_pending", "SSL_read", "SSL_read_ex", "SSL_set_bio",
    "SSL_set_fd", "SSL_set_verify", "SSL_shutdown", "SSL_write", "SSL_write_ex",
    // libcrypto
    "AES_cbc_encrypt", "AES_decrypt", "AES_encrypt", "AES_set_decrypt_key",
    "AES_set_encrypt_key", "BN_bin2bn", "BN_bn2bin", "BN_free", "BN_new",
    "BN_num_bytes", "CRYPTO_free", "DH_free", "DH_new", "EVP_CIPHER_CTX_free",
    "EVP_CIPHER_CTX_new", "EVP_CIPHER_CTX_ctrl", "EVP_CIPHER_fetch",
    "EVP_DecryptFinal_ex", "EVP_DecryptInit_ex", "EVP_DecryptUpdate",
    "EVP_DigestFinal_ex", "EVP_DigestFinalXOF", "EVP_DigestInit_ex",
    "EVP_DigestUpdate", "EVP_MD_CTX_free", "EVP_MD_CTX_new", "EVP_MD_CTX_reset",
    "EVP_MD_fetch", "EVP_get_digestbyname", "EVP_EncryptFinal_ex",
    "EVP_EncryptInit_ex", "EVP_EncryptUpdate", "EVP_PKEY_CTX_free",
    "EVP_PKEY_CTX_new", "EVP_PKEY_decrypt", "EVP_PKEY_derive",
    "EVP_PKEY_derive_init", "EVP_PKEY_encrypt", "EVP_PKEY_free",
    "EVP_PKEY_keygen", "EVP_PKEY_keygen_init", "EVP_PKEY_new", "EVP_PKEY_sign",
    "EVP_PKEY_verify", "MD5_Final", "MD5_Init", "MD5_Update", "RSA_free",
    "RSA_generate_key", "RSA_new", "RSA_private_decrypt", "RSA_private_encrypt",
    "RSA_public_decrypt", "RSA_public_encrypt", "SHA1_Final", "SHA1_Init",
    "SHA1_Update", "SHA256_Final", "SHA256_Init", "SHA256_Update",
    // android native
    "AAssetManager_fromJava", "AAssetManager_open", "AAsset_close",
    "AAsset_getLength", "AAsset_read", "ANativeWindow_fromSurface",
    "ANativeWindow_getHeight", "ANativeWindow_getWidth", "ANativeWindow_lock",
    "ANativeWindow_unlockAndPost",
    // egl / gles
    "eglChooseConfig", "eglCreateContext", "eglCreateWindowSurface",
    "eglDestroyContext", "eglDestroySurface", "eglGetDisplay", "eglInitialize",
    "eglMakeCurrent", "eglSwapBuffers", "eglTerminate", "glBindBuffer",
    "glBindTexture", "glBufferData", "glClear", "glClearColor", "glCompileShader",
    "glCreateProgram", "glCreateShader", "glDeleteTextures", "glDrawArrays",
    "glDrawElements", "glEnableVertexAttribArray", "glGenBuffers",
    "glGenTextures", "glGetString", "glLinkProgram", "glUniform1f", "glUniform4f",
    "glUseProgram", "glVertexAttribPointer", "glViewport",
];

fn math_dispatch(uc: &mut Unicorn<'_, ()>, name: &str) -> u64 {
    let float_variant =
        name.ends_with('f') && MATH_NAMES.iter().any(|m| *m == &name[..name.len() - 1]);
    let base = if float_variant {
        &name[..name.len() - 1]
    } else {
        name
    };
    let get0 = |uc: &Unicorn<'_, ()>| -> f64 {
        if float_variant {
            f32::from_bits(uc.reg_read(RegisterARM64::S0).unwrap_or(0) as u32) as f64
        } else {
            f64::from_bits(uc.reg_read(RegisterARM64::D0).unwrap_or(0))
        }
    };
    let get1 = |uc: &Unicorn<'_, ()>| -> f64 {
        if float_variant {
            f32::from_bits(uc.reg_read(RegisterARM64::S1).unwrap_or(0) as u32) as f64
        } else {
            f64::from_bits(uc.reg_read(RegisterARM64::D1).unwrap_or(0))
        }
    };
    let x = get0(uc);
    let y = get1(uc);
    let r: f64 = match base {
        "fabs" => x.abs(),
        "sqrt" => x.sqrt(),
        "pow" => x.powf(y),
        "exp" => x.exp(),
        "exp2" => x.exp2(),
        "log" => x.ln(),
        "log2" => x.log2(),
        "log10" => x.log10(),
        "sin" => x.sin(),
        "cos" => x.cos(),
        "tan" => x.tan(),
        "asin" => x.asin(),
        "acos" => x.acos(),
        "atan" => x.atan(),
        "atan2" => x.atan2(y),
        "sinh" => x.sinh(),
        "cosh" => x.cosh(),
        "tanh" => x.tanh(),
        "fmod" => x % y,
        "remainder" => (x / y).round().mul_add(-y, x),
        "hypot" => x.hypot(y),
        "floor" => x.floor(),
        "ceil" => x.ceil(),
        "round" => x.round(),
        "trunc" => x.trunc(),
        "nearbyint" | "rint" => x.round_ties_even(),
        "fdim" => (x - y).max(0.0),
        "fma" => {
            let z = f64::from_bits(uc.reg_read(RegisterARM64::D2).unwrap_or(0));
            x.mul_add(y, z)
        }
        _ => x,
    };
    if float_variant {
        let _ = uc.reg_write(RegisterARM64::S0, (r as f32).to_bits() as u64);
    } else {
        let _ = uc.reg_write(RegisterARM64::D0, r.to_bits());
    }
    0
}

// ---------------------------------------------------------------------------
// Main libc dispatch

/// Dispatch one trapped libc import. Returns the value for `X0`.
pub fn dispatch_libc(uc: &mut Unicorn<'_, ()>, sh: &mut Shared, name: &str) -> u64 {
    let a = regs_of(uc);
    let is_math = MATH_NAMES.contains(&name)
        || (name.ends_with('f') && MATH_NAMES.iter().any(|m| *m == &name[..name.len() - 1]));

    let ret: u64 = match name {
        // ---- memory -------------------------------------------------------
        "malloc" => {
            let size = a[0] as usize;
            if size > HEAP_SIZE as usize {
                0
            } else {
                let ptr = sh.heap.alloc(size.max(1), 16);
                // Zero recycled blocks: deterministic solver behaviour, and
                // it keeps uninitialised-read paths (common in C++ static
                // init) on the boring zero path instead of wild pointers.
                if ptr != 0 && size > 0 {
                    let _ = gm_write(uc, ptr, &vec![0u8; size]);
                }
                ptr
            }
        }
        "calloc" => {
            let total = (a[0] as usize).saturating_mul(a[1] as usize);
            if total > HEAP_SIZE as usize {
                0
            } else {
                let ptr = sh.heap.alloc(total.max(1), 16);
                if ptr != 0 && total > 0 {
                    let _ = gm_write(uc, ptr, &vec![0u8; total]);
                }
                ptr
            }
        }
        "realloc" => {
            let (ptr, size) = (a[0], a[1] as usize);
            if ptr == 0 {
                sh.heap.alloc(size.max(1), 16)
            } else if size == 0 {
                sh.heap.free(ptr);
                0
            } else {
                let old = sh.heap.size_of(ptr).unwrap_or(0);
                let nptr = sh.heap.alloc(size.max(1), 16);
                if nptr != 0 && old > 0 {
                    let n = old.min(size);
                    if let Ok(data) = gm_read(uc, ptr, n) {
                        let _ = gm_write(uc, nptr, &data);
                    }
                    sh.heap.free(ptr);
                }
                nptr
            }
        }
        "free" => {
            sh.heap.free(a[0]);
            0
        }
        "aligned_alloc" | "memalign" => {
            let align = (a[0] as usize).max(8);
            sh.heap.alloc((a[1] as usize).max(1), align)
        }
        "valloc" => sh.heap.alloc((a[0] as usize).max(1), 4096),
        "posix_memalign" => {
            // (void **out, size_t align, size_t size)
            let ptr = sh
                .heap
                .alloc((a[2] as usize).max(1), (a[1] as usize).max(8));
            if a[0] != 0 {
                gm_write_u64(uc, a[0], ptr);
            }
            if ptr == 0 { 12 } else { 0 } // ENOMEM
        }
        "mmap" => {
            let len = align4096(a[1] as usize);
            let ptr = sh.heap.alloc(len.max(4096), 4096);
            if ptr != 0 && len > 0 {
                let _ = gm_write(uc, ptr, &vec![0u8; len]);
            }
            if ptr == 0 { u64::MAX } else { ptr } // MAP_FAILED
        }
        "munmap" | "mprotect" | "mlock" | "munlock" | "madalign" => 0,
        "mallopt" | "malloc_trim" | "malloc_usable_size" => {
            if name == "malloc_usable_size" {
                sh.heap.size_of(a[0]).unwrap_or(0) as u64
            } else {
                0
            }
        }

        // ---- raw memory/string ops -----------------------------------------
        "memcpy" | "__memcpy_chk" => {
            let n = if name.ends_with("_chk") { a[2] } else { a[2] };
            do_memcpy(uc, a[0], a[1], n)
        }
        "memmove" | "__memmove_chk" => do_memcpy(uc, a[0], a[1], a[2]),
        "memset" | "__memset_chk" => do_memset(uc, a[0], a[1] as u8, a[2]),
        "bzero" => {
            do_memset(uc, a[0], 0, a[1]);
            0
        }
        "memcmp" => {
            let n = a[2] as usize;
            let l = gm_read(uc, a[0], n).unwrap_or_default();
            let r = gm_read(uc, a[1], n).unwrap_or_default();
            let mut v = 0i64;
            for i in 0..n.min(l.len()).min(r.len()) {
                if l[i] != r[i] {
                    v = if l[i] < r[i] { -1 } else { 1 };
                    break;
                }
            }
            v as u64
        }
        "memchr" => {
            let needle = a[1] as u8;
            let n = a[2] as usize;
            let data = gm_read(uc, a[0], n).unwrap_or_default();
            match data.iter().position(|&b| b == needle) {
                Some(i) => a[0] + i as u64,
                None => 0,
            }
        }
        "strlen" => guest_strlen(uc, a[0]) as u64,
        "strnlen" => {
            let max = a[1] as usize;
            let bytes = guest_bytes(uc, a[0], max);
            let nl = gm_read(uc, a[0], max).unwrap_or_default();
            let _ = bytes;
            nl.iter().position(|&b| b == 0).unwrap_or(max.min(nl.len())) as u64
        }
        "strcpy" | "__strcpy_chk" => {
            let src = guest_bytes(uc, a[1], 1 << 20);
            let mut data = src;
            data.push(0);
            let _ = gm_write(uc, a[0], &data);
            a[0]
        }
        "strncpy" | "__strncpy_chk" => {
            let n = a[2] as usize;
            let src = guest_bytes(uc, a[1], n.min(1 << 20));
            let mut data = vec![0u8; n];
            let take = src.len().min(n);
            data[..take].copy_from_slice(&src[..take]);
            // strncpy pads with NULs up to n (already zero-filled). If the
            // source is longer/equal there is no terminator — matches C.
            let _ = gm_write(uc, a[0], &data);
            a[0]
        }
        "strcat" | "__strcat_chk" => {
            let dst_len = guest_strlen(uc, a[0]);
            let src = guest_bytes(uc, a[1], 1 << 20);
            let mut data = src;
            data.push(0);
            let _ = gm_write(uc, a[0] + dst_len as u64, &data);
            a[0]
        }
        "strncat" => {
            let dst_len = guest_strlen(uc, a[0]);
            let src = guest_bytes(uc, a[1], a[2] as usize);
            let mut data = src;
            data.push(0);
            let _ = gm_write(uc, a[0] + dst_len as u64, &data);
            a[0]
        }
        "strcmp" => {
            let l = guest_bytes(uc, a[0], 1 << 20);
            let r = guest_bytes(uc, a[1], 1 << 20);
            let mut v = 0i64;
            for i in 0..=l.len().min(r.len()) {
                let lb = l.get(i).copied().unwrap_or(0);
                let rb = r.get(i).copied().unwrap_or(0);
                if lb != rb {
                    v = lb as i32 as i64 - rb as i32 as i64;
                    break;
                }
            }
            v as u64
        }
        "strncmp" => {
            let n = a[2] as usize;
            let l = guest_bytes(uc, a[0], n);
            let r = guest_bytes(uc, a[1], n);
            let mut v = 0i64;
            for i in 0..n {
                let lb = l.get(i).copied().unwrap_or(0);
                let rb = r.get(i).copied().unwrap_or(0);
                if lb != rb {
                    v = lb as i32 as i64 - rb as i32 as i64;
                    break;
                }
                if lb == 0 {
                    break;
                }
            }
            v as u64
        }
        "strstr" => {
            let hay = guest_bytes(uc, a[0], 1 << 20);
            let needle = guest_bytes(uc, a[1], 1 << 20);
            if needle.is_empty() {
                a[0]
            } else if hay.len() >= needle.len() {
                let mut found = 0u64;
                for i in 0..=(hay.len() - needle.len()) {
                    if &hay[i..i + needle.len()] == needle.as_slice() {
                        found = a[0] + i as u64;
                        break;
                    }
                }
                found
            } else {
                0
            }
        }
        "strchr" => {
            let needle = a[1] as u8;
            let hay = gm_read(uc, a[0], guest_strlen(uc, a[0]) + 1).unwrap_or_default();
            match hay.iter().position(|&b| b == needle) {
                Some(i) => a[0] + i as u64,
                None => 0,
            }
        }
        "strrchr" => {
            let needle = a[1] as u8;
            let hay = gm_read(uc, a[0], guest_strlen(uc, a[0]) + 1).unwrap_or_default();
            match hay.iter().rposition(|&b| b == needle) {
                Some(i) => a[0] + i as u64,
                None => 0,
            }
        }
        "strspn" | "strcspn" => {
            let hay = guest_bytes(uc, a[0], 1 << 20);
            let set = guest_bytes(uc, a[1], 1 << 20);
            let mut n = 0usize;
            for b in &hay {
                let inside = set.contains(b);
                if (name == "strspn" && inside) || (name == "strcspn" && !inside) {
                    n += 1;
                } else {
                    break;
                }
            }
            n as u64
        }
        "strpbrk" => {
            let hay = guest_bytes(uc, a[0], 1 << 20);
            let set = guest_bytes(uc, a[1], 1 << 20);
            match hay.iter().position(|b| set.contains(b)) {
                Some(i) => a[0] + i as u64,
                None => 0,
            }
        }
        "strtok" | "strtok_r" => {
            let (mut cur, delim_ptr, save_ptr) = if name == "strtok_r" {
                (a[0], a[1], a[2])
            } else {
                (a[0], a[1], 0)
            };
            if cur == 0 {
                cur = sh.strtok_ptr;
            }
            if cur == 0 {
                0
            } else {
                let delims = guest_bytes(uc, delim_ptr, 4096);
                let mut start = cur;
                // skip leading delimiters
                loop {
                    let b = gm_read(uc, start, 1)
                        .ok()
                        .and_then(|v| v.first().copied())
                        .unwrap_or(0);
                    if b != 0 && delims.contains(&b) {
                        start += 1;
                    } else {
                        break;
                    }
                }
                if gm_read(uc, start, 1).map(|v| v[0]).unwrap_or(0) == 0 {
                    sh.strtok_ptr = 0;
                    if save_ptr != 0 {
                        gm_write_u64(uc, save_ptr, 0);
                    }
                    0
                } else {
                    let mut end = start;
                    loop {
                        let b = gm_read(uc, end, 1)
                            .ok()
                            .and_then(|v| v.first().copied())
                            .unwrap_or(0);
                        if b == 0 || delims.contains(&b) {
                            break;
                        }
                        end += 1;
                        if end - start > (1 << 20) {
                            break;
                        }
                    }
                    let next = if gm_read(uc, end, 1).map(|v| v[0]).unwrap_or(0) == 0 {
                        end
                    } else {
                        let _ = gm_write(uc, end, &[0]);
                        end + 1
                    };
                    sh.strtok_ptr = next;
                    if save_ptr != 0 {
                        gm_write_u64(uc, save_ptr, next);
                    }
                    start
                }
            }
        }
        "strdup" => {
            let src = guest_bytes(uc, a[0], 1 << 20);
            let mut data = src;
            data.push(0);
            alloc_bytes(uc, sh, &data)
        }
        "strndup" => {
            let n = a[1] as usize;
            let raw = gm_read(uc, a[0], n).unwrap_or_default();
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            let mut data = raw[..end].to_vec();
            data.push(0);
            alloc_bytes(uc, sh, &data)
        }
        "basename" => {
            // Return a pointer into the original string (POSIX allows this).
            let s = gm_read_cstr(uc, a[0]);
            match s.rfind('/') {
                Some(i) => a[0] + (i + 1) as u64,
                None => a[0],
            }
        }

        // ---- formatted output ------------------------------------------------
        "sprintf" | "__sprintf_chk" => {
            let (dst, fmt_at) = if name.ends_with("_chk") {
                (a[0], a[3])
            } else {
                (a[0], a[1])
            };
            let text = format_from(uc, fmt_at, if name.ends_with("_chk") { 4 } else { 2 });
            let mut data = text.as_bytes().to_vec();
            data.push(0);
            let _ = gm_write(uc, dst, &data);
            text.len() as u64
        }
        "snprintf" | "__snprintf_chk" => {
            let (dst, cap, fmt_at, start) = if name.ends_with("_chk") {
                (a[0], a[3] as usize, a[4], 5)
            } else {
                (a[0], a[1] as usize, a[2], 3)
            };
            let text = format_from(uc, fmt_at, start);
            let would = text.len() as u64;
            if cap > 0 && dst != 0 {
                let take = (cap - 1).min(text.len());
                let mut data = text.as_bytes()[..take].to_vec();
                data.push(0);
                let _ = gm_write(uc, dst, &data);
            }
            would
        }
        "vsprintf" => {
            let fmt = gm_read_cstr(uc, a[1]);
            let ints = va_ints(uc, a[2], 6);
            let text = format_guest(uc, &fmt, &ints, &fp_args(uc));
            let mut data = text.as_bytes().to_vec();
            data.push(0);
            let _ = gm_write(uc, a[0], &data);
            text.len() as u64
        }
        "vsnprintf" => {
            let fmt = gm_read_cstr(uc, a[2]);
            let ints = va_ints(uc, a[3], 6);
            let text = format_guest(uc, &fmt, &ints, &fp_args(uc));
            let would = text.len() as u64;
            let cap = a[1] as usize;
            if cap > 0 && a[0] != 0 {
                let take = (cap - 1).min(text.len());
                let mut data = text.as_bytes()[..take].to_vec();
                data.push(0);
                let _ = gm_write(uc, a[0], &data);
            }
            would
        }
        "printf" | "__printf_chk" => {
            let (fmt_at, start) = if name.ends_with("_chk") {
                (a[1], 2)
            } else {
                (a[0], 1)
            };
            let text = format_from(uc, fmt_at, start);
            print_stdout(text.as_bytes());
            text.len() as u64
        }
        "fprintf" | "__fprintf_chk" => {
            let (stream, fmt_at, start) = if name.ends_with("_chk") {
                (a[0], a[2], 3)
            } else {
                (a[0], a[1], 2)
            };
            let text = format_from(uc, fmt_at, start);
            let fd = file_fd_of(uc, stream);
            if fd == 2 {
                print_stderr(text.as_bytes());
            } else if fd > 2 {
                if let Some(f) = sh.fds.get_mut(&fd) {
                    if f.writable {
                        let pos = f.pos.min(f.data.len());
                        if pos == f.data.len() {
                            f.data.extend_from_slice(text.as_bytes());
                        } else {
                            let end = (pos + text.len()).min(f.data.len());
                            f.data[pos..end].copy_from_slice(&text.as_bytes()[..end - pos]);
                            if pos + text.len() > f.data.len() {
                                f.data
                                    .extend_from_slice(&text.as_bytes()[f.data.len() - pos..]);
                            }
                        }
                        f.pos += text.len();
                    }
                }
            } else {
                print_stdout(text.as_bytes());
            }
            text.len() as u64
        }
        "vfprintf" | "vprintf" => {
            // va_list approximation: first qwords at the va pointer.
            let (fmt_at, va, stream) = if name == "vfprintf" {
                (a[1], a[2], a[0])
            } else {
                (a[0], a[1], 0)
            };
            let fmt = gm_read_cstr(uc, fmt_at);
            let ints = va_ints(uc, va, 6);
            let text = format_guest(uc, &fmt, &ints, &fp_args(uc));
            if stream != 0 && file_fd_of(uc, stream) == 2 {
                print_stderr(text.as_bytes());
            } else {
                print_stdout(text.as_bytes());
            }
            text.len() as u64
        }
        "puts" => {
            let s = gm_read_cstr(uc, a[0]);
            print_stdout(format!("{s}\n").as_bytes());
            (s.len() + 1) as u64
        }
        "putchar" | "putc" | "fputc" => {
            let ch = (a[0] as u8) as char;
            let stream = if name == "putchar" {
                0
            } else {
                a[if name == "putc" { 1 } else { 1 }]
            };
            let fd = if stream == 0 {
                1
            } else {
                file_fd_of(uc, stream)
            };
            if fd == 2 {
                print_stderr(ch.to_string().as_bytes());
            } else if fd > 2 {
                if let Some(f) = sh.fds.get_mut(&fd) {
                    if f.pos < f.data.len() {
                        f.data[f.pos] = a[0] as u8;
                    } else {
                        f.data.push(a[0] as u8);
                    }
                    f.pos += 1;
                }
            } else {
                print_stdout(ch.to_string().as_bytes());
            }
            a[0] as u8 as u64
        }
        "fputs" => {
            let s = gm_read_cstr(uc, a[0]);
            let fd = file_fd_of(uc, a[1]);
            if fd == 2 {
                print_stderr(s.as_bytes());
            } else if fd > 2 {
                if let Some(f) = sh.fds.get_mut(&fd) {
                    if f.writable {
                        f.data.extend_from_slice(s.as_bytes());
                        f.pos = f.data.len();
                    }
                }
            } else {
                print_stdout(s.as_bytes());
            }
            0 // fputs: non-negative on success
        }
        "perror" => {
            let s = gm_read_cstr(uc, a[0]);
            eprintln!("{s}: ohmyso stub error");
            0
        }

        // ---- parsing -----------------------------------------------------------
        "atoi" => parse_int(&gm_read_cstr(uc, a[0]), 10).0 as u32 as u64,
        "atol" => parse_int(&gm_read_cstr(uc, a[0]), 10).0 as u64,
        "atoll" => parse_int(&gm_read_cstr(uc, a[0]), 10).0 as u64,
        "strtol" | "strtoll" | "__strtol_internal" => {
            let s = gm_read_cstr(uc, a[0]);
            let (v, used) = parse_int(&s, a[2] as u32);
            if a[1] != 0 {
                gm_write_u64(uc, a[1], a[0] + used as u64);
            }
            v as u64
        }
        "strtoul" | "strtoull" => {
            let s = gm_read_cstr(uc, a[0]);
            let (v, used) = parse_int(&s, a[2] as u32);
            if a[1] != 0 {
                gm_write_u64(uc, a[1], a[0] + used as u64);
            }
            v as u64
        }
        "strtod" | "atof" => {
            let s = gm_read_cstr(uc, a[0]);
            let v: f64 = s.trim().parse().unwrap_or(0.0);
            let _ = uc.reg_write(RegisterARM64::D0, v.to_bits());
            if name == "strtod" && a[1] != 0 {
                // endptr: skip over the numeric token (approximation)
                let used = s.trim_start().len() - s.trim().trim_start().len();
                let _ = used;
                gm_write_u64(uc, a[1], a[0]);
            }
            0
        }
        "strtof" | "atof32" => {
            let s = gm_read_cstr(uc, a[0]);
            let v: f32 = s.trim().parse().unwrap_or(0.0);
            let _ = uc.reg_write(RegisterARM64::S0, v.to_bits() as u64);
            0
        }
        "sscanf" => {
            if sh.trace_libc {
                eprintln!("[libc] sscanf stubbed (input parsing not implemented)");
            }
            0 // EOF-ish: no conversions performed
        }

        // ---- random ---------------------------------------------------------------
        "rand" | "random" => (sh.next_rand() & 0x7fff_ffff) as u64,
        "srand" | "srandom" => {
            sh.rand_state = a[0]
                .wrapping_mul(2862933555777941757)
                .wrapping_add(3037000493)
                | 1;
            0
        }
        "arc4random" => sh.next_rand() as u64,
        "arc4random_buf" | "getentropy" => {
            let len = a[1] as usize;
            let mut buf = vec![0u8; len];
            for chunk in buf.chunks_mut(4) {
                let r = sh.next_rand().to_le_bytes();
                chunk.copy_from_slice(&r[..chunk.len()]);
            }
            let _ = gm_write(uc, a[0], &buf);
            if name == "getentropy" { 0 } else { 0 }
        }

        // ---- time -------------------------------------------------------------------
        "clock_gettime" => {
            write_timespec(uc, sh, a[0], a[1]);
            0
        }
        "gettimeofday" => {
            write_timeval(uc, a[0]);
            if a[1] != 0 {
                let _ = gm_write(uc, a[1], &vec![0u8; 16]);
            }
            0
        }
        "time" => {
            let (sec, _) = now_unix();
            if a[0] != 0 {
                let _ = gm_write(uc, a[0], &sec.to_le_bytes());
            }
            sec as u64
        }
        "clock" => sh.started.elapsed().as_micros() as u64,
        "sleep" | "usleep" | "nanosleep" => 0, // deliberate no-op: solver speed
        "gmtime" | "localtime" => {
            let t = {
                let mut b = [0u8; 8];
                let _ = uc.mem_read(a[0], &mut b);
                i64::from_le_bytes(b)
            };
            let ptr = sh.heap.alloc(56, 8);
            fill_tm(uc, ptr, t);
            ptr
        }
        "gmtime_r" | "localtime_r" => {
            let t = {
                let mut b = [0u8; 8];
                let _ = uc.mem_read(a[0], &mut b);
                i64::from_le_bytes(b)
            };
            fill_tm(uc, a[1], t);
            a[1]
        }
        "asctime" | "ctime" => {
            let t = {
                let mut b = [0u8; 8];
                let _ = uc.mem_read(a[0], &mut b);
                i64::from_le_bytes(b)
            };
            let days = t.div_euclid(86_400);
            let secs = t.rem_euclid(86_400);
            let (y, m, d) = civil_from_days(days);
            let s = format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}\n",
                y,
                m,
                d,
                secs / 3600,
                (secs / 60) % 60,
                secs % 60
            );
            alloc_cstr(uc, sh, &s)
        }
        "strftime" => {
            let _ = gm_write(uc, a[0], &[0u8]);
            0
        }

        // ---- logging ------------------------------------------------------------------
        "__android_log_print" => {
            let prio = a[0] as i32;
            let tag = gm_read_cstr(uc, a[1]);
            let msg = format_from(uc, a[2], 3);
            eprintln!("[android-log prio={prio}] {tag}: {msg}");
            msg.len() as u64
        }
        "__android_log_write" => {
            let prio = a[0] as i32;
            let tag = gm_read_cstr(uc, a[1]);
            let msg = gm_read_cstr(uc, a[2]);
            eprintln!("[android-log prio={prio}] {tag}: {msg}");
            msg.len() as u64
        }
        "__android_log_vprint" => {
            let prio = a[0] as i32;
            let tag = gm_read_cstr(uc, a[1]);
            let fmt = gm_read_cstr(uc, a[2]);
            let ints = va_ints(uc, a[3], 6);
            let msg = format_guest(uc, &fmt, &ints, &fp_args(uc));
            eprintln!("[android-log prio={prio}] {tag}: {msg}");
            msg.len() as u64
        }
        "__android_log_assert" => {
            let tag = gm_read_cstr(uc, a[1]);
            let msg = format_from(uc, a[2], 3);
            eprintln!("[android-log ASSERT] {tag}: {msg}");
            stop_guest(uc, sh, format!("__android_log_assert: {msg}"));
            0
        }

        // ---- anti-debug / process identity ----------------------------------------------
        "ptrace" => 0,
        "prctl" => 0,
        "getpid" => std::process::id() as u64,
        "gettid" => std::process::id() as u64,
        "getppid" => 1,
        "getuid" | "geteuid" => 1000,
        "getgid" | "getegid" => 1000,
        "gethostname" => {
            let mut data = b"localhost".to_vec();
            data.push(0);
            let _ = gm_write(uc, a[0], &data);
            0
        }
        "uname" => {
            if a[0] != 0 {
                let fields = [
                    "Linux",
                    "localhost",
                    "5.15.0-ohmyso",
                    "#1 ohmyso",
                    "aarch64",
                    "",
                ];
                for (i, f) in fields.iter().enumerate() {
                    let mut buf = vec![0u8; 65];
                    let fb = f.as_bytes();
                    let take = fb.len().min(64);
                    buf[..take].copy_from_slice(&fb[..take]);
                    let _ = gm_write(uc, a[0] + (i * 65) as u64, &buf);
                }
            }
            0
        }
        "sysconf" => match a[0] {
            30 => 4096, // _SC_PAGESIZE (aarch64)
            33 => 100,  // _SC_CLK_TCK
            _ => 4,     // benign default: online processors
        },
        "get_nprocs" | "get_nprocs_conf" => 4,
        "__errno_location" | "__errno" => {
            if sh.errno_addr == 0 {
                sh.errno_addr = sh.heap.alloc(8, 8);
            }
            sh.errno_addr
        }
        "getenv" => {
            let key = gm_read_cstr(uc, a[0]);
            match key.as_str() {
                "PATH" => alloc_cstr(uc, sh, "/system/bin:/system/xbin"),
                "TMPDIR" => alloc_cstr(uc, sh, "/data/local/tmp"),
                _ => 0,
            }
        }
        "setenv" | "unsetenv" | "putenv" | "clearenv" => 0,
        // ---- Android system properties (anti-emulator checks live here) ----
        "__system_property_get" => {
            let key = gm_read_cstr(uc, a[0]);
            match system_property_value(&key) {
                Some(value) => {
                    let bytes = value.as_bytes();
                    if a[1] != 0 {
                        let mut out = bytes.to_vec();
                        out.push(0);
                        let _ = gm_write(uc, a[1], &out);
                    }
                    bytes.len() as u64
                }
                None => 0,
            }
        }
        "__system_property_find" | "__system_property_read_callback" => 0,
        "__system_property_read" => {
            // (prop_info*, char *buf) -> length; report empty.
            if a[1] != 0 {
                let _ = gm_write(uc, a[1], &[0u8]);
            }
            0
        }
        "getauxval" => match a[0] {
            6 => 4096,                           // AT_PAGESZ
            11 | 12 | 13 | 14 => 1000,           // AT_UID/EUID/GID/EGID
            15 => alloc_cstr(uc, sh, "aarch64"), // AT_PLATFORM
            16 => 3,                             // AT_HWCAP: FP|ASIMD
            17 => 100,                           // AT_CLKTCK
            25 => {
                // AT_RANDOM: pointer to 16 fresh bytes
                let mut buf = [0u8; 16];
                for chunk in buf.chunks_mut(4) {
                    let r = sh.next_rand().to_le_bytes();
                    chunk.copy_from_slice(&r[..chunk.len()]);
                }
                alloc_bytes(uc, sh, &buf)
            }
            _ => 0,
        },

        // ---- files -----------------------------------------------------------------------
        "fopen" | "__fopen_chk" => {
            let path = gm_read_cstr(uc, a[0]);
            let mode = gm_read_cstr(uc, a[1]);
            let writable = mode.contains('w') || mode.contains('a') || mode.contains('+');
            match open_fake(sh, &path, writable, writable) {
                Some(fd) => make_file_ptr(uc, sh, fd),
                None => {
                    if sh.trace_libc {
                        eprintln!("[libc] fopen(\"{path}\") -> NULL (not found / no dummy)");
                    }
                    0
                }
            }
        }
        "fdopen" => make_file_ptr(uc, sh, a[0] as i64),
        "freopen" => {
            let path = gm_read_cstr(uc, a[0]);
            let mode = gm_read_cstr(uc, a[1]);
            let writable = mode.contains('w') || mode.contains('a') || mode.contains('+');
            match open_fake(sh, &path, writable, writable) {
                Some(_fd) => {
                    let old = file_fd_of(uc, a[2]);
                    if old >= 0 {
                        sh.fds.remove(&old);
                    }
                    a[2]
                }
                None => 0,
            }
        }
        "fclose" => {
            let fd = file_fd_of(uc, a[0]);
            if fd >= 0 {
                sh.fds.remove(&fd);
            }
            sh.heap.free(a[0]);
            0
        }
        "fread" => {
            let fd = file_fd_of(uc, a[3]);
            let size = a[1].max(1) as usize;
            let want = size.saturating_mul(a[2] as usize);
            match sh.fds.get_mut(&fd) {
                Some(f) => {
                    let avail = f.data.len().saturating_sub(f.pos).min(want);
                    let data: Vec<u8> = f.data[f.pos..f.pos + avail].to_vec();
                    f.pos += avail;
                    let _ = gm_write(uc, a[0], &data);
                    (avail / size) as u64
                }
                None => 0,
            }
        }
        "fwrite" => {
            let fd = file_fd_of(uc, a[3]);
            let size = a[1].max(1) as usize;
            let total = size.saturating_mul(a[2] as usize);
            let data = gm_read(uc, a[0], total).unwrap_or_default();
            match sh.fds.get_mut(&fd) {
                Some(f) if f.writable => {
                    if f.pos >= f.data.len() {
                        f.data.extend_from_slice(&data);
                    } else {
                        let end = (f.pos + data.len()).min(f.data.len());
                        f.data[f.pos..end].copy_from_slice(&data[..end - f.pos]);
                        if f.pos + data.len() > f.data.len() {
                            f.data.extend_from_slice(&data[f.data.len() - f.pos..]);
                        }
                    }
                    f.pos += data.len();
                    (data.len() / size) as u64
                }
                _ => 0,
            }
        }
        "fgets" | "__fgets_chk" => {
            let fd = file_fd_of(uc, a[2]);
            let cap = (a[1] as usize).saturating_sub(1);
            match sh.fds.get_mut(&fd) {
                Some(f) if cap > 0 && f.pos < f.data.len() => {
                    let mut end = f.pos;
                    while end < f.data.len() && end - f.pos < cap {
                        let b = f.data[end];
                        end += 1;
                        if b == b'\n' {
                            break;
                        }
                    }
                    let mut data: Vec<u8> = f.data[f.pos..end].to_vec();
                    f.pos = end;
                    data.push(0);
                    let _ = gm_write(uc, a[0], &data);
                    a[0]
                }
                _ => 0,
            }
        }
        "fseek" => {
            let fd = file_fd_of(uc, a[0]);
            let off = a[1] as i64;
            match sh.fds.get_mut(&fd) {
                Some(f) => {
                    let base = match a[2] {
                        0 => 0,
                        2 => f.data.len() as i64,
                        _ => f.pos as i64,
                    };
                    let np = base.saturating_add(off);
                    if np < 0 {
                        u64::MAX
                    } else {
                        f.pos = np as usize;
                        0
                    }
                }
                None => u64::MAX,
            }
        }
        "ftell" => {
            let fd = file_fd_of(uc, a[0]);
            sh.fds.get(&fd).map(|f| f.pos as u64).unwrap_or(u64::MAX)
        }
        "rewind" => {
            let fd = file_fd_of(uc, a[0]);
            if let Some(f) = sh.fds.get_mut(&fd) {
                f.pos = 0;
            }
            0
        }
        "feof" => {
            let fd = file_fd_of(uc, a[0]);
            u64::from(
                sh.fds
                    .get(&fd)
                    .map(|f| f.pos >= f.data.len())
                    .unwrap_or(true),
            )
        }
        "ferror" | "fflush" | "setvbuf" | "setbuf" | "setbuffer" => 0,
        "fileno" => file_fd_of(uc, a[0]) as u64,
        "popen" => {
            let cmd = gm_read_cstr(uc, a[0]);
            eprintln!("[libc] popen(\"{cmd}\") stubbed -> NULL");
            0
        }
        "pclose" => 0,
        "open" | "open64" => {
            let path = gm_read_cstr(uc, a[0]);
            let flags = a[1] as i32;
            let writable = flags & 0b11 != 0;
            let create = flags & 0o100 != 0;
            match open_fake(sh, &path, writable, create) {
                Some(fd) => fd as u64,
                None => u64::MAX,
            }
        }
        "openat" => {
            let path = gm_read_cstr(uc, a[1]);
            let flags = a[2] as i32;
            let writable = flags & 0b11 != 0;
            let create = flags & 0o100 != 0;
            match open_fake(sh, &path, writable, create) {
                Some(fd) => fd as u64,
                None => u64::MAX,
            }
        }
        "creat" => {
            let path = gm_read_cstr(uc, a[0]);
            open_fake(sh, &path, true, true)
                .map(|fd| fd as u64)
                .unwrap_or(u64::MAX)
        }
        "read" => {
            let fd = a[0] as i64;
            let want = a[2] as usize;
            match sh.fds.get_mut(&fd) {
                Some(f) => {
                    let avail = f.data.len().saturating_sub(f.pos).min(want);
                    let data: Vec<u8> = f.data[f.pos..f.pos + avail].to_vec();
                    f.pos += avail;
                    let _ = gm_write(uc, a[1], &data);
                    avail as u64
                }
                None => 0, // stdin / unknown: EOF
            }
        }
        "write" => {
            let fd = a[0] as i64;
            let data = gm_read(uc, a[1], a[2] as usize).unwrap_or_default();
            if fd == 1 {
                print_stdout(&data);
                data.len() as u64
            } else if fd == 2 {
                print_stderr(&data);
                data.len() as u64
            } else if let Some(f) = sh.fds.get_mut(&fd) {
                if f.writable {
                    if f.pos >= f.data.len() {
                        f.data.extend_from_slice(&data);
                    } else {
                        f.data.splice(f.pos..f.pos, data.iter().copied());
                    }
                    f.pos += data.len();
                    data.len() as u64
                } else {
                    u64::MAX
                }
            } else {
                u64::MAX
            }
        }
        "lseek" => {
            let fd = a[0] as i64;
            let off = a[1] as i64;
            match sh.fds.get_mut(&fd) {
                Some(f) => {
                    let base = match a[2] {
                        0 => 0,
                        2 => f.data.len() as i64,
                        _ => f.pos as i64,
                    };
                    let np = base.saturating_add(off);
                    if np < 0 {
                        u64::MAX
                    } else {
                        f.pos = np as usize;
                        np as u64
                    }
                }
                None => u64::MAX,
            }
        }
        "close" => {
            let fd = a[0] as i64;
            if sh.fds.remove(&fd).is_some() || fd < 3 {
                0
            } else {
                u64::MAX
            }
        }
        "access" | "faccessat" => {
            let path = gm_read_cstr(uc, if name == "faccessat" { a[1] } else { a[0] });
            if resolve_content(&path).is_some() {
                0
            } else {
                u64::MAX
            }
        }
        "unlink" | "remove" | "rmdir" | "mkdir" | "chmod" | "fchmod" | "truncate" | "ftruncate" => {
            0
        }
        "stat" | "lstat" | "__xstat" | "stat64" | "lstat64" => {
            let path = gm_read_cstr(uc, a[0]);
            let buf = a[1];
            if buf != 0 {
                let _ = gm_write(uc, buf, &vec![0u8; 144]);
            }
            if resolve_content(&path).is_some() || path.starts_with("/proc/") {
                0
            } else {
                u64::MAX
            }
        }
        "fstat" | "fstat64" => {
            if a[1] != 0 {
                let _ = gm_write(uc, a[1], &vec![0u8; 144]);
            }
            0
        }
        "fstatat" | "newfstatat" | "statx" => {
            if a[2] != 0 {
                let _ = gm_write(uc, a[2], &vec![0u8; 144]);
            }
            0
        }
        "readlink" => {
            let path = gm_read_cstr(uc, a[0]);
            let target = if path.contains("/proc/self/exe") {
                "/data/app/ohmyso/lib/libohmyso.so"
            } else if path.contains("/proc/self/cwd") {
                "/data/local/tmp"
            } else {
                ""
            };
            if target.is_empty() {
                u64::MAX
            } else {
                let bytes = target.as_bytes();
                let take = bytes.len().min(a[2] as usize);
                let _ = gm_write(uc, a[1], &bytes[..take]);
                take as u64
            }
        }
        "getcwd" => {
            let mut data = b"/data/local/tmp".to_vec();
            data.push(0);
            let _ = gm_write(uc, a[0], &data);
            a[0]
        }
        "chdir" => 0,
        "opendir" => {
            // Non-NULL handle; readdir immediately reports EOF.
            sh.heap.alloc(16, 8)
        }
        "readdir" | "readdir64" => 0,
        "closedir" => 0,
        "rewinddir" => 0,

        // ---- dynamic loading ---------------------------------------------------
        "dlopen" | "android_dlopen_ext" | "__android_dlopen_ext" => {
            let path = if a[0] == 0 {
                "<self>".to_string()
            } else {
                gm_read_cstr(uc, a[0])
            };
            if sh.trace_libc {
                eprintln!("[libc] dlopen(\"{path}\") -> mock handle");
            }
            alloc_cstr(uc, sh, &path)
        }
        "dlsym" => {
            let sym = gm_read_cstr(uc, a[1]);
            match sh.exports.get(&sym) {
                Some(&addr) => addr,
                None => {
                    eprintln!("[libc] dlsym(\"{sym}\") not in this .so's exports -> NULL");
                    0
                }
            }
        }
        "dlerror" => alloc_cstr(uc, sh, "ohmyso: mock dlerror (no error)"),
        "dlclose" => 0,
        "dladdr" => 0,
        "dlvsym" => {
            let sym = gm_read_cstr(uc, a[1]);
            sh.exports.get(&sym).copied().unwrap_or(0)
        }

        // ---- threads / sync -------------------------------------------------------
        "pthread_create" => {
            eprintln!("[libc] pthread_create stubbed — guest thread will NOT run");
            0
        }
        "pthread_once" => {
            // Mark done without calling the routine (cannot re-enter Unicorn
            // from inside a hook). Solvers: run the init func via --offset.
            if a[0] != 0 {
                let v = gm_read(uc, a[0], 4).unwrap_or_default();
                if v.iter().all(|&b| b == 0) {
                    let _ = gm_write(uc, a[0], &1u32.to_le_bytes());
                    eprintln!("[libc] pthread_once: init routine NOT executed (stub)");
                }
            }
            0
        }
        "pthread_self" => {
            if sh.pthread_self_addr == 0 {
                sh.pthread_self_addr = sh.heap.alloc(64, 8);
            }
            sh.pthread_self_addr
        }
        "pthread_equal" => u64::from(a[0] == a[1]),
        "pthread_join" | "pthread_detach" | "pthread_cancel" | "pthread_kill" => 0,
        "pthread_mutex_lock"
        | "pthread_mutex_trylock"
        | "pthread_mutex_unlock"
        | "pthread_cond_wait"
        | "pthread_cond_signal"
        | "pthread_cond_broadcast"
        | "pthread_cond_timedwait"
        | "pthread_rwlock_rdlock"
        | "pthread_rwlock_wrlock"
        | "pthread_rwlock_unlock"
        | "pthread_spin_lock"
        | "pthread_spin_unlock" => 0,
        "pthread_getspecific" => 0,
        "pthread_setspecific" => 0,
        "pthread_key_create" => {
            if a[0] != 0 {
                gm_write_u64(uc, a[0], 0);
            }
            0
        }
        "pthread_getattr_np"
        | "pthread_attr_init"
        | "pthread_attr_setstacksize"
        | "pthread_attr_setdetachstate"
        | "pthread_attr_destroy" => 0,

        // ---- signals / process exit ---------------------------------------------------
        "signal" | "sigaction" | "sigemptyset" | "sigfillset" | "sigaddset" | "sigprocmask"
        | "sigpending" | "sighandler_t" => {
            if name == "sigaction" && a[2] != 0 {
                let _ = gm_write(uc, a[2], &vec![0u8; 64]);
            }
            0
        }
        "raise" | "kill" | "tgkill" => 0,
        "exit" | "_exit" | "_Exit" | "quick_exit" => {
            stop_guest(uc, sh, format!("libc {name}({})", a[0] as i32));
            a[0]
        }
        "abort" => {
            stop_guest(uc, sh, "libc abort()".into());
            0
        }
        "__stack_chk_fail" => {
            stop_guest(
                uc,
                sh,
                "stack canary check failed (__stack_chk_fail)".into(),
            );
            0
        }
        "__assert_fail" => {
            let expr = gm_read_cstr(uc, a[0]);
            let file = gm_read_cstr(uc, a[1]);
            eprintln!("[libc] assert failed: {expr} ({file}:{})", a[2] as i32);
            stop_guest(uc, sh, format!("assert: {expr}"));
            0
        }
        "atexit" | "__cxa_atexit" | "__cxa_finalize" | "__cxa_thread_atexit" => 0,
        // ---- TLS / C++ runtime ---------------------------------------------------
        "__tls_get_addr" => {
            // GD-model argument: {u64 module_id, u64 offset}. Serve a zeroed
            // guest TLS scratch block based at TPIDR_EL0's block + offset.
            let off = if a[0] != 0 {
                gm_read_u64(uc, a[0] + 8)
            } else {
                0
            };
            if sh.tls_base == 0 {
                sh.tls_base = sh.heap.alloc(0x1_0000, 64);
            }
            sh.tls_base.wrapping_add(off)
        }
        "__cxa_guard_acquire" => {
            if a[0] == 0 {
                0
            } else {
                let cur = gm_read_u64(uc, a[0]);
                if cur & 1 == 1 {
                    0 // already initialized
                } else {
                    // Single-threaded mock: mark now, caller initializes.
                    gm_write_u64(uc, a[0], cur | 1);
                    1
                }
            }
        }
        "__cxa_guard_release" => {
            if a[0] != 0 {
                gm_write_u64(uc, a[0], gm_read_u64(uc, a[0]) | 1);
            }
            0
        }
        "__cxa_guard_abort" => {
            if a[0] != 0 {
                gm_write_u64(uc, a[0], gm_read_u64(uc, a[0]) & !1);
            }
            0
        }
        // libc++ hash-table sizing helper: smallest prime >= n. Returning
        // the stub 0 here makes unordered_map bucket counts 0, which sends
        // lookups down wild-pointer paths — implement it for real.
        "_ZNSt6__ndk112__next_primeEm" => next_prime(a[0]),
        "__cxa_begin_catch" => a[0],
        "__cxa_end_catch" => 0,
        "__cxa_allocate_exception" => sh.heap.alloc((a[0] as usize).max(16), 16),
        "__cxa_free_exception" => {
            sh.heap.free(a[0]);
            0
        }
        "__cxa_throw"
        | "__cxa_rethrow"
        | "__cxa_pure_virtual"
        | "__cxa_call_unexpected"
        | "_Unwind_Resume"
        | "_Unwind_RaiseException" => {
            eprintln!("[libc] {name}: C++ exception unwinding is not supported (stopping)");
            stop_guest(uc, sh, format!("uncaught exception via {name}"));
            0
        }
        "system" => {
            let cmd = gm_read_cstr(uc, a[0]);
            eprintln!("[libc] system(\"{cmd}\") stubbed -> 0");
            0
        }
        "syscall" => {
            let nr = a[0];
            let mut sargs = [0u64; 6];
            sargs.copy_from_slice(&a[1..7.min(8)]);
            handle_syscall(uc, sh, nr, &sargs) as u64
        }
        "qsort" | "qsort_r" | "bsearch" => {
            eprintln!("[libc] {name} stubbed: guest comparator callbacks cannot re-enter Unicorn");
            0
        }

        // ---- compiler-rt helpers ---------------------------------------------------------
        "__divsi3" | "__aeabi_idiv" => {
            let d = a[1] as i32;
            if d == 0 {
                0
            } else {
                ((a[0] as i32) / d) as u32 as u64
            }
        }
        "__udivsi3" | "__aeabi_uidiv" => {
            if a[1] == 0 {
                0
            } else {
                ((a[0] as u32) / (a[1] as u32)) as u64
            }
        }
        "__modsi3" | "__aeabi_imod" => {
            let d = a[1] as i32;
            if d == 0 {
                0
            } else {
                ((a[0] as i32) % d) as u32 as u64
            }
        }
        "__umodsi3" | "__aeabi_umod" => {
            if a[1] == 0 {
                0
            } else {
                ((a[0] as u32) % (a[1] as u32)) as u64
            }
        }
        "__divdi3" => {
            let d = a[1] as i64;
            if d == 0 {
                0
            } else {
                ((a[0] as i64) / d) as u64
            }
        }
        "__udivdi3" => {
            if a[1] == 0 {
                0
            } else {
                a[0] / a[1]
            }
        }
        "__moddi3" => {
            let d = a[1] as i64;
            if d == 0 {
                0
            } else {
                ((a[0] as i64) % d) as u64
            }
        }
        "__umoddi3" => {
            if a[1] == 0 {
                0
            } else {
                a[0] % a[1]
            }
        }
        "__muldi3" => a[0].wrapping_mul(a[1]),
        "__ashldi3" | "__aeabi_llsl" => a[0] << (a[1] as u32),
        "__lshrdi3" | "__aeabi_llsr" => a[0] >> (a[1] as u32),
        "__ashrdi3" | "__aeabi_llasr" => ((a[0] as i64) >> (a[1] as u32)) as u64,
        "__clzsi2" | "__aeabi_clz" => (a[0] as u32).leading_zeros() as u64,
        "__clzdi2" => a[0].leading_zeros() as u64,
        "__ctzsi2" => (a[0] as u32).trailing_zeros() as u64,
        "__ctzdi2" => a[0].trailing_zeros() as u64,
        "__popcountsi2" => (a[0] as u32).count_ones() as u64,
        "__popcountdi2" => a[0].count_ones() as u64,
        "__fixdfsi" => {
            let v = f64::from_bits(uc.reg_read(RegisterARM64::D0).unwrap_or(0));
            v as i32 as u32 as u64
        }
        "__fixdfdi" => {
            let v = f64::from_bits(uc.reg_read(RegisterARM64::D0).unwrap_or(0));
            v as i64 as u64
        }
        "__fixunsdfsi" => {
            let v = f64::from_bits(uc.reg_read(RegisterARM64::D0).unwrap_or(0));
            v as u32 as u64
        }
        "__fixunsdfdi" => {
            let v = f64::from_bits(uc.reg_read(RegisterARM64::D0).unwrap_or(0));
            v as u64
        }
        "__floatsidf" => {
            let v = a[0] as u32 as i32 as f64;
            let _ = uc.reg_write(RegisterARM64::D0, v.to_bits());
            0
        }
        "__floatdidf" => {
            let v = a[0] as i64 as f64;
            let _ = uc.reg_write(RegisterARM64::D0, v.to_bits());
            0
        }
        "__floatsisf" => {
            let v = a[0] as u32 as i32 as f32;
            let _ = uc.reg_write(RegisterARM64::S0, v.to_bits() as u64);
            0
        }
        "__extendsfdf2" => {
            let v = f32::from_bits(uc.reg_read(RegisterARM64::S0).unwrap_or(0) as u32) as f64;
            let _ = uc.reg_write(RegisterARM64::D0, v.to_bits());
            0
        }
        "__truncdfsf2" => {
            let v = f64::from_bits(uc.reg_read(RegisterARM64::D0).unwrap_or(0)) as f32;
            let _ = uc.reg_write(RegisterARM64::S0, v.to_bits() as u64);
            0
        }

        _ if is_math => math_dispatch(uc, name),

        // C++ operator new/delete (libc++abi symbols, name-mangled).
        // `_Znwm…` = operator new(size_t[, nothrow/align]), `_Znam…` = new[],
        // `_ZdlPv…`/`_ZdaPv…` = delete/delete[] (incl. sized delete).
        _ if name.starts_with("_Znwm") || name.starts_with("_Znam") => {
            let size = a[0] as usize;
            if size > HEAP_SIZE as usize {
                0
            } else {
                let ptr = sh.heap.alloc(size.max(1), 16);
                if ptr != 0 && size > 0 {
                    let _ = gm_write(uc, ptr, &vec![0u8; size]);
                }
                ptr
            }
        }
        _ if name.starts_with("_ZdlPv") || name.starts_with("_ZdaPv") => {
            sh.heap.free(a[0]);
            0
        }

        _ if name.ends_with("_chk") => {
            // Generic fortify fallback: strip _chk and dispatch the base
            // function (its trailing dest-size argument is simply unused).
            let base = name.strip_suffix("_chk").unwrap_or(name);
            dispatch_libc(uc, sh, base)
        }
        _ if name.starts_with("pthread_") => 0,
        _ if name.starts_with("__") && is_known_libc(&name[2..]) => {
            dispatch_libc(uc, sh, &name[2..])
        }
        _ if STUB_IMPORTS.contains(&name) => {
            // Socket-like calls return -1 (INVALID_SOCKET / EAI_FAIL), the
            // rest return 0 / NULL. Never crashes.
            match name {
                "socket" | "connect" | "bind" | "listen" | "accept4" | "accept"
                | "send" | "recv" | "sendto" | "recvfrom" | "getpeername"
                | "getsockname" | "getaddrinfo" | "getnameinfo" => u64::MAX,
                _ => 0,
            }
        }
        _ => {
            if sh.undef_logged.insert(name.to_string()) {
                eprintln!("[libc] unimplemented import '{name}' stubbed -> 0");
            }
            0
        }
    };

    if sh.trace_libc {
        eprintln!(
            "[libc] {name}({:#x}, {:#x}, {:#x}, {:#x}) -> {ret:#x}",
            a[0], a[1], a[2], a[3]
        );
    }
    ret
}

fn is_known_libc(name: &str) -> bool {
    matches!(
        name,
        "memcpy"
            | "memmove"
            | "memset"
            | "memcmp"
            | "strlen"
            | "strcpy"
            | "strncpy"
            | "strcmp"
            | "strncmp"
            | "sprintf"
            | "snprintf"
            | "printf"
            | "fprintf"
            | "malloc"
            | "free"
            | "calloc"
            | "realloc"
            | "fopen"
            | "fclose"
            | "fread"
            | "fwrite"
            | "fgets"
            | "puts"
            | "strcat"
            | "strncat"
            | "strstr"
            | "strchr"
            | "strrchr"
            | "strdup"
            | "strndup"
    )
}

fn align4096(n: usize) -> usize {
    n.div_ceil(4096) * 4096
}

// ---------------------------------------------------------------------------
// Syscall bridge (SVC #0, number in X8)

/// Handle one Linux AArch64 syscall. Returns the value for `X0` (as signed).
pub fn handle_syscall(uc: &mut Unicorn<'_, ()>, sh: &mut Shared, nr: u64, a: &[u64; 6]) -> i64 {
    let ret: i64 = match nr {
        56 => {
            // openat(dirfd, path, flags, mode)
            let path = gm_read_cstr(uc, a[1]);
            let flags = a[2] as i32;
            let writable = flags & 0b11 != 0;
            let create = flags & 0o100 != 0;
            match open_fake(sh, &path, writable, create) {
                Some(fd) => fd,
                None => -1,
            }
        }
        57 => {
            let fd = a[0] as i64;
            if sh.fds.remove(&fd).is_some() || fd < 3 {
                0
            } else {
                -1
            }
        }
        62 => {
            // lseek
            let fd = a[0] as i64;
            let off = a[1] as i64;
            match sh.fds.get_mut(&fd) {
                Some(f) => {
                    let base = match a[2] {
                        0 => 0,
                        2 => f.data.len() as i64,
                        _ => f.pos as i64,
                    };
                    let np = base.saturating_add(off);
                    if np < 0 {
                        -1
                    } else {
                        f.pos = np as usize;
                        np
                    }
                }
                None => -1,
            }
        }
        63 => {
            // read
            let fd = a[0] as i64;
            let want = a[2] as usize;
            match sh.fds.get_mut(&fd) {
                Some(f) => {
                    let avail = f.data.len().saturating_sub(f.pos).min(want);
                    let data: Vec<u8> = f.data[f.pos..f.pos + avail].to_vec();
                    f.pos += avail;
                    let _ = gm_write(uc, a[1], &data);
                    avail as i64
                }
                None => 0,
            }
        }
        64 => {
            // write
            let fd = a[0] as i64;
            let data = gm_read(uc, a[1], a[2] as usize).unwrap_or_default();
            if fd == 1 {
                print_stdout(&data);
                data.len() as i64
            } else if fd == 2 {
                print_stderr(&data);
                data.len() as i64
            } else if let Some(f) = sh.fds.get_mut(&fd) {
                if f.writable {
                    if f.pos >= f.data.len() {
                        f.data.extend_from_slice(&data);
                    } else {
                        f.data.splice(f.pos..f.pos, data.iter().copied());
                    }
                    f.pos += data.len();
                    data.len() as i64
                } else {
                    -1
                }
            } else {
                -1
            }
        }
        79 => {
            // newfstatat(dirfd, path, buf, flags)
            if a[2] != 0 {
                let _ = gm_write(uc, a[2], &vec![0u8; 144]);
            }
            0
        }
        80 => {
            // fstat(fd, buf)
            if a[1] != 0 {
                let _ = gm_write(uc, a[1], &vec![0u8; 144]);
            }
            0
        }
        93 | 94 => {
            stop_guest(uc, sh, format!("syscall exit({})", a[0] as i32));
            0
        }
        98 => 0,  // futex: pretend woken (avoids immediate deadlock spin)
        101 => 0, // nanosleep: no-op
        113 => {
            write_timespec(uc, sh, a[0], a[1]);
            0
        }
        117 => 0, // ptrace
        123 => {
            // sched_getaffinity: report 4 online CPUs
            if a[2] != 0 && (a[1] as usize) >= 1 {
                let _ = gm_write(uc, a[1], &[0x0f]);
            }
            8
        }
        124 => 0, // sched_yield
        129 => 0, // kill: ignore
        134 => 0, // rt_sigaction
        135 => 0, // rt_sigprocmask
        160 => {
            // uname(buf)
            if a[0] != 0 {
                let fields = [
                    "Linux",
                    "localhost",
                    "5.15.0-ohmyso",
                    "#1 ohmyso",
                    "aarch64",
                    "",
                ];
                for (i, f) in fields.iter().enumerate() {
                    let mut buf = vec![0u8; 65];
                    let fb = f.as_bytes();
                    let take = fb.len().min(64);
                    buf[..take].copy_from_slice(&fb[..take]);
                    let _ = gm_write(uc, a[0] + (i * 65) as u64, &buf);
                }
            }
            0
        }
        165 => {
            // getrusage(who, buf)
            if a[1] != 0 {
                let _ = gm_write(uc, a[1], &vec![0u8; 144]);
            }
            0
        }
        169 => {
            // gettimeofday(tv, tz)
            write_timeval(uc, a[0]);
            if a[1] != 0 {
                let _ = gm_write(uc, a[1], &vec![0u8; 16]);
            }
            0
        }
        172 => std::process::id() as i64, // getpid
        173 => 1,                         // getppid
        174 | 175 => 1000,                // getuid / geteuid
        176 | 177 => 1000,                // getgid / getegid
        178 => std::process::id() as i64, // gettid
        214 => {
            // brk: hand out a heap block and stick to it
            if sh.brk_cur == 0 {
                sh.brk_cur = sh.heap.alloc(0x1_0000, 4096);
            }
            sh.brk_cur as i64
        }
        215 => 0, // munmap
        220 => {
            eprintln!("[syscall] clone() stubbed -> -1 (threads do not run)");
            -1
        }
        221 => -1, // execve: never exec
        222 => {
            // mmap(addr, len, prot, flags, fd, off)
            let len = align4096(a[1] as usize);
            let ptr = sh.heap.alloc(len.max(4096), 4096);
            if ptr != 0 && len > 0 {
                let _ = gm_write(uc, ptr, &vec![0u8; len]);
            }
            if ptr == 0 { -1 } else { ptr as i64 }
        }
        226 => 0, // mprotect
        261 => 0, // prlimit64 (approx nr): pretend OK
        278 => {
            // getrandom(buf, len, flags)
            let len = a[1] as usize;
            let mut buf = vec![0u8; len];
            for chunk in buf.chunks_mut(4) {
                let r = sh.next_rand().to_le_bytes();
                chunk.copy_from_slice(&r[..chunk.len()]);
            }
            let _ = gm_write(uc, a[0], &buf);
            len as i64
        }
        _ => {
            if sh.trace_libc {
                eprintln!(
                    "[syscall] nr={nr} args=({:#x},{:#x},{:#x},{:#x}) -> 0 (stub)",
                    a[0], a[1], a[2], a[3]
                );
            }
            0
        }
    };
    ret
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_int_cases() {
        assert_eq!(parse_int("42", 10), (42, 2));
        assert_eq!(parse_int("  -12", 10), (-12, 5));
        assert_eq!(parse_int("0x1f", 0), (31, 4));
        assert_eq!(parse_int("010", 0), (8, 3));
        assert_eq!(parse_int("xyz", 10), (0, 0));
        assert_eq!(parse_int("ff", 16), (255, 2));
    }

    #[test]
    fn resolve_proc_dummies() {
        let maps = resolve_content("/proc/self/maps").unwrap();
        assert!(!maps.is_empty());
        let status_bytes = resolve_content("/proc/self/status").unwrap();
        let status = String::from_utf8_lossy(&status_bytes);
        assert!(status.contains("TracerPid:\t0"));
    }

    #[test]
    fn next_prime_cases() {
        assert_eq!(next_prime(0), 2);
        assert_eq!(next_prime(1), 2);
        assert_eq!(next_prime(2), 2);
        assert_eq!(next_prime(3), 3);
        assert_eq!(next_prime(4), 5);
        assert_eq!(next_prime(14), 17);
        assert_eq!(next_prime(100), 101);
        assert_eq!(next_prime(1024), 1031);
    }

    #[test]
    fn civil_conversion() {
        // Unix epoch
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        // 2000-01-01 is 10957 days after epoch
        assert_eq!(civil_from_days(10957), (2000, 1, 1));
    }
}
