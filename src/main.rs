//! `ohmyso` CLI — think like a `.so` solver running experiments:
//!
//! ```text
//! doctor <so>   fingerprint + risk flags + experiment plan (no execution)
//! solve  <so>   discover (init_array + JNI_OnLoad/RegisterNatives), then
//!               try every Java_*/registered native in a FRESH emulator
//! run    <so>   one targeted experiment with typed args & return decoding
//! info   <so>   static listing: segments, sections, symbols, relocations
//! ```

use std::collections::HashMap;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use ohmyso::emulator::{CliArg, Emulator, EmulatorOptions};
use ohmyso::jni::MockValue;
use ohmyso::loader::{ElfInfo, classify_imports, reloc_type_name};
use ohmyso::memory::{BINARY_BASE, STOP_ADDR};

#[derive(Parser)]
#[command(
    name = "ohmyso",
    version,
    about = "Android ARM64 .so emulator & JNI solver (no device / JVM needed)",
    long_about = "Load an Android AArch64 .so, mock JNI + Bionic libc, run target \
                  functions by name or offset, and inspect results. \
                  Start with `doctor` for a fingerprint + experiment plan, \
                  `solve` for automated discovery, `run` for one experiment."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Static listing: arch, sections, imports/exports, init_array, relocations.
    Info {
        /// Path to the ARM64 .so file.
        path: PathBuf,
    },
    /// Triage fingerprint + solver experiment plan (does not execute code).
    Doctor {
        /// Path to the ARM64 .so file.
        path: PathBuf,
    },
    /// Run one function (by symbol name or raw offset) and decode the return.
    Run {
        /// Path to the ARM64 .so file.
        path: PathBuf,
        /// Exported symbol name (e.g. Java_com_example_Foo_bar, JNI_OnLoad),
        /// a RegisterNatives-discovered name, or native:<name>.
        #[arg(long)]
        func: Option<String>,
        /// Raw offset (hex 0x1234 = ELF vaddr; 0x40xxxx = guest address).
        #[arg(long)]
        offset: Option<String>,
        /// Prepend JNIEnv* and a dummy jobject (Java_* convention: X0, X1).
        #[arg(long)]
        jni: bool,
        /// Typed argument (repeatable): int:42, hex:0x1337, str:"text",
        /// bytes:deadbeef, file:input.bin, float:1.5, double:2.5,
        /// bool:true, null, class:com/x/Foo, obj:com/x/Foo.
        #[arg(long = "args", value_name = "ARG")]
        args: Vec<String>,
        /// Return decoding: void, int, i32, hex, bool, jstring, jbytearray,
        /// cstring, hexdump:N.
        #[arg(long = "ret", default_value = "hex")]
        ret: String,
        /// Execute .init_array constructors before the target.
        #[arg(long = "run-init")]
        run_init: bool,
        /// Call JNI_OnLoad(JavaVM*, NULL) first and harvest RegisterNatives.
        #[arg(long = "jni-onload")]
        jni_onload: bool,
        /// Log every JNI call.
        #[arg(long = "trace-jni")]
        trace_jni: bool,
        /// Log every libc stub call.
        #[arg(long = "trace-libc")]
        trace_libc: bool,
        /// Print every executed instruction (very verbose).
        #[arg(long = "trace-asm")]
        trace_asm: bool,
        /// Instruction budget per call (infinite-loop protection).
        #[arg(long = "max-insns", default_value_t = 10_000_000)]
        max_insns: u64,
        /// Memory watchpoint: log every guest write to this address (hex).
        #[arg(long = "watch", value_name = "ADDR")]
        watch: Option<String>,
        /// Mock a Java method return (repeatable):
        /// 'com/x/Foo#bar()I=7', 'com/x/Foo#getName=str:bob', 'check=true'.
        #[arg(long = "mock")]
        mock: Vec<String>,
        /// JSON file mapping method keys to mock returns:
        /// {"com/x/Foo#bar()I": 7, "name": "bob"}
        #[arg(long = "mock-json")]
        mock_json: Option<PathBuf>,
        /// Report changed bytes in writable segments after the call.
        #[arg(long = "diff-data")]
        diff_data: bool,
        /// Call the target N times in the same emulator (stateful counters).
        #[arg(long = "repeat", default_value_t = 1)]
        repeat: u64,
    },
    /// Automated experiment loop: discovery phase (init_array + JNI_OnLoad /
    /// RegisterNatives), then try every Java_* export and discovered native
    /// in a fresh emulator instance with the --args template.
    Solve {
        /// Path to the ARM64 .so file.
        path: PathBuf,
        /// Typed arg template applied to every trial (repeatable).
        #[arg(long = "args", value_name = "ARG")]
        args: Vec<String>,
        /// Skip .init_array / JNI_OnLoad during trials.
        #[arg(long = "no-init")]
        no_init: bool,
        /// Only run the discovery phase, do not trial-call exports.
        #[arg(long = "no-try-exports")]
        no_try_exports: bool,
        /// Group exports by class: call nativeCreate first in one emulator
        /// per class, then the rest with the created pointer (via JNI field
        /// storage and/or as first argument). Create->use chaining.
        #[arg(long = "session")]
        session: bool,
        /// Cap on trial calls.
        #[arg(long = "max-trials", default_value_t = 64)]
        max_trials: usize,
        #[arg(long = "trace-jni")]
        trace_jni: bool,
        #[arg(long = "trace-libc")]
        trace_libc: bool,
        #[arg(long = "trace-asm")]
        trace_asm: bool,
        #[arg(long = "max-insns", default_value_t = 10_000_000)]
        max_insns: u64,
        #[arg(long = "mock")]
        mock: Vec<String>,
        #[arg(long = "mock-json")]
        mock_json: Option<PathBuf>,
        /// DEX file whose method signatures fill in Java_* export prototypes.
        #[arg(long = "dex")]
        dex: Option<PathBuf>,
    },
    /// Extract printable strings with file offsets (-k keyword filter).
    Strings {
        /// Path to the .so/.elf file.
        path: PathBuf,
        #[arg(short = 'n', long = "min-len", default_value_t = 4)]
        min_len: usize,
        #[arg(short = 'k', long)]
        keyword: Option<String>,
        #[arg(long, default_value_t = 200)]
        limit: usize,
    },
    /// List/filter exported and imported symbols.
    Symbols {
        /// Path to the .so/.elf file.
        path: PathBuf,
        /// Optional substring pattern (case-sensitive).
        pattern: Option<String>,
    },
    /// Hexdump guest memory (post-relocation) at an offset, no execution.
    Dump {
        /// Path to the ARM64 .so file.
        path: PathBuf,
        /// Offset: ELF vaddr (0x1234) or guest address (0x40xxxx).
        #[arg(long)]
        offset: String,
        #[arg(long, default_value_t = 256)]
        len: usize,
        /// Run .init_array constructors before dumping (decryptors usually live here).
        #[arg(long = "run-init")]
        run_init: bool,
        /// Call this exported symbol before dumping (to trigger decryption in-place).
        #[arg(long = "func")]
        func: Option<String>,
        /// Call this raw offset (ELF vaddr) before dumping (to trigger decryption in-place).
        #[arg(long = "call-addr")]
        call_addr: Option<String>,
    },
    /// Deterministic mutation fuzzing of a str:/bytes:/file: argument.
    /// Each round gets a fresh emulator; crashing rounds replay with
    /// the same --seed and round index via the library `fuzz::mutate`.
    Fuzz {
        /// Path to the ARM64 .so file.
        path: PathBuf,
        #[arg(long)]
        func: Option<String>,
        #[arg(long)]
        offset: Option<String>,
        /// Prepend JNIEnv*/this (Java_* convention).
        #[arg(long)]
        jni: bool,
        /// Arg template; the LAST str:/bytes:/file: arg is mutated.
        #[arg(long = "args", value_name = "ARG")]
        args: Vec<String>,
        /// Number of rounds.
        #[arg(long = "count", default_value_t = 64)]
        count: u64,
        /// Mutation seed (replayability).
        #[arg(long = "seed", default_value_t = 1)]
        seed: u64,
        #[arg(long = "run-init")]
        run_init: bool,
        #[arg(long = "jni-onload")]
        jni_onload: bool,
        #[arg(long = "trace-jni")]
        trace_jni: bool,
        #[arg(long = "trace-libc")]
        trace_libc: bool,
        #[arg(long = "trace-asm")]
        trace_asm: bool,
        #[arg(long = "max-insns", default_value_t = 10_000_000)]
        max_insns: u64,
        #[arg(long = "mock")]
        mock: Vec<String>,
        #[arg(long = "mock-json")]
        mock_json: Option<PathBuf>,
    },
    /// Take a whole APK: list its ARM64 .so libraries (+ DEX signatures),
    /// optionally extract them and/or solve one library in-session.
    Apk {
        /// Path to the .apk file.
        path: PathBuf,
        /// Extract all arm64 .so files into this directory.
        #[arg(long = "extract", value_name = "DIR")]
        extract: Option<PathBuf>,
        /// Solve the first lib whose entry contains PATTERN (DEX sigs used).
        #[arg(long = "solve", value_name = "PATTERN")]
        solve: Option<String>,
        /// Session (create->use chaining) mode for --solve.
        #[arg(long = "session")]
        session: bool,
        /// Solve every arm64 .so in the APK in session mode, aggregating results.
        #[arg(long = "batch-solve")]
        batch_solve: bool,
    },
    /// Disassemble ARM64 code at a symbol or offset (Capstone, static).
    Disasm {
        /// Path to the ARM64 .so file.
        path: PathBuf,
        #[arg(long)]
        func: Option<String>,
        #[arg(long)]
        offset: Option<String>,
        /// Number of instructions to decode.
        #[arg(long, default_value_t = 32)]
        count: usize,
    },
}

// ---------------------------------------------------------------------------
// Argument parsing helpers

fn parse_i64_radix(s: &str) -> Result<i64> {
    let s = s.trim();
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else {
        (false, s.strip_prefix('+').unwrap_or(s))
    };
    let v = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        i64::from_str_radix(hex, 16)
    } else {
        rest.parse::<i64>()
    }
    .with_context(|| format!("bad integer: {s:?}"))?;
    Ok(if neg { -v } else { v })
}

fn parse_u64_radix(s: &str) -> Result<u64> {
    let s = s.trim();
    if s.starts_with('-') {
        return Ok(parse_i64_radix(s)? as u64);
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).with_context(|| format!("bad hex value: {s:?}"))
    } else {
        s.parse::<u64>()
            .with_context(|| format!("bad integer: {s:?}"))
    }
}

fn parse_offset_str(s: &str) -> Result<u64> {
    parse_u64_radix(s)
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        s[1..s.len() - 1].to_string()
    } else {
        s.to_string()
    }
}

/// Parse one `--args` token into a typed argument.
fn parse_cli_arg(token: &str) -> Result<CliArg> {
    if let Some((kind, rest)) = token.split_once(':') {
        match kind {
            "int" => return Ok(CliArg::Int(parse_i64_radix(rest)?)),
            "hex" => return Ok(CliArg::UInt(parse_u64_radix(rest)?)),
            "ptr" => return Ok(CliArg::UInt(parse_u64_radix(rest)?)),
            "str" | "string" => return Ok(CliArg::Str(unquote(rest))),
            "bytes" => {
                let cleaned: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
                let cleaned = cleaned
                    .strip_prefix("0x")
                    .or_else(|| cleaned.strip_prefix("0X"))
                    .map(|s| s.to_string())
                    .unwrap_or(cleaned);
                let bytes = hex::decode(&cleaned)
                    .with_context(|| format!("bad hex in bytes: arg {token:?}"))?;
                return Ok(CliArg::Bytes(bytes));
            }
            "file" => return Ok(CliArg::File(PathBuf::from(rest))),
            "float" => {
                return Ok(CliArg::Float(
                    rest.parse::<f32>()
                        .with_context(|| format!("bad float: {rest:?}"))?,
                ));
            }
            "double" => {
                return Ok(CliArg::Double(
                    rest.parse::<f64>()
                        .with_context(|| format!("bad double: {rest:?}"))?,
                ));
            }
            "bool" => {
                return Ok(CliArg::Bool(matches!(
                    rest.trim().to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes"
                )));
            }
            "null" | "zero" => return Ok(CliArg::Null),
            "class" => return Ok(CliArg::Class(rest.to_string())),
            "obj" | "object" => return Ok(CliArg::Object(rest.to_string())),
            _ => {}
        }
    }
    // Bare token: number if it parses as one, otherwise a string.
    if let Ok(v) = parse_i64_radix(token) {
        // Distinguish a real number from a word parse_i64_radix would reject:
        // parse_i64_radix("abc") errors, so reaching here with Ok means digits.
        if token
            .trim_start_matches(['-', '+'])
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == 'X')
        {
            return Ok(CliArg::Int(v));
        }
    }
    Ok(CliArg::Str(unquote(token)))
}

fn parse_mock_value(raw: &str) -> MockValue {
    let raw = raw.trim();
    match raw.to_ascii_lowercase().as_str() {
        "true" => return MockValue::Bool(true),
        "false" => return MockValue::Bool(false),
        _ => {}
    }
    if let Some(s) = raw.strip_prefix("str:") {
        return MockValue::Str(unquote(s));
    }
    if raw.starts_with('"') && raw.ends_with('"') && raw.len() >= 2 {
        return MockValue::Str(unquote(raw));
    }
    if let Ok(v) = parse_i64_radix(raw) {
        // parse_i64_radix accepts plain decimals/hex only, good enough here.
        let looks_numeric = raw
            .trim_start_matches(['-', '+'])
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == 'x' || c == 'X');
        if looks_numeric {
            return MockValue::Int(v);
        }
    }
    if let Ok(f) = raw.parse::<f64>() {
        if raw.contains('.') || raw.contains('e') || raw.contains('E') {
            return MockValue::Double(f);
        }
    }
    MockValue::Str(raw.to_string())
}

// -- tiny JSON object parser for --mock-json (string keys; string/number/
//    bool values). Deliberately dependency-free.

struct JsonScan {
    chars: Vec<char>,
    pos: usize,
}

impl JsonScan {
    fn skip_ws(&mut self) {
        while self.pos < self.chars.len() && self.chars[self.pos].is_whitespace() {
            self.pos += 1;
        }
    }
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }
    fn expect(&mut self, c: char) -> Result<()> {
        self.skip_ws();
        if self.peek() == Some(c) {
            self.pos += 1;
            Ok(())
        } else {
            bail!("mock-json: expected '{c}' at offset {}", self.pos)
        }
    }
    fn parse_string(&mut self) -> Result<String> {
        self.skip_ws();
        if self.peek() != Some('"') {
            bail!("mock-json: expected string at offset {}", self.pos);
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.chars.len() {
            let c = self.chars[self.pos];
            self.pos += 1;
            match c {
                '"' => return Ok(out),
                '\\' => {
                    let e = *self
                        .chars
                        .get(self.pos)
                        .ok_or_else(|| anyhow::anyhow!("mock-json: dangling escape"))?;
                    self.pos += 1;
                    match e {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'n' => out.push('\n'),
                        't' => out.push('\t'),
                        'r' => out.push('\r'),
                        'b' => out.push('\u{8}'),
                        'f' => out.push('\u{c}'),
                        'u' => {
                            let hex: String = self.chars
                                [self.pos..(self.pos + 4).min(self.chars.len())]
                                .iter()
                                .collect();
                            self.pos += hex.len();
                            if let Ok(n) = u32::from_str_radix(&hex, 16) {
                                out.push(char::from_u32(n).unwrap_or('\u{fffd}'));
                            }
                        }
                        other => out.push(other),
                    }
                }
                _ => out.push(c),
            }
        }
        bail!("mock-json: unterminated string")
    }
    fn parse_value(&mut self) -> Result<Option<MockValue>> {
        self.skip_ws();
        match self.peek() {
            Some('"') => Ok(Some(MockValue::Str(self.parse_string()?))),
            Some('t') => {
                self.consume_word("true")?;
                Ok(Some(MockValue::Bool(true)))
            }
            Some('f') => {
                self.consume_word("false")?;
                Ok(Some(MockValue::Bool(false)))
            }
            Some('n') => {
                self.consume_word("null")?;
                Ok(None)
            }
            Some(_) => {
                let start = self.pos;
                while self.pos < self.chars.len()
                    && (self.chars[self.pos].is_ascii_digit()
                        || matches!(self.chars[self.pos], '-' | '+' | '.' | 'e' | 'E'))
                {
                    self.pos += 1;
                }
                let tok: String = self.chars[start..self.pos].iter().collect();
                Ok(Some(parse_mock_value(&tok)))
            }
            None => bail!("mock-json: unexpected end of input"),
        }
    }
    fn consume_word(&mut self, w: &str) -> Result<()> {
        for c in w.chars() {
            if self.peek() != Some(c) {
                bail!("mock-json: expected '{w}'");
            }
            self.pos += 1;
        }
        Ok(())
    }
}

fn parse_mock_json(text: &str) -> Result<HashMap<String, MockValue>> {
    let mut sc = JsonScan {
        chars: text.chars().collect(),
        pos: 0,
    };
    let mut map = HashMap::new();
    sc.expect('{')?;
    sc.skip_ws();
    if sc.peek() == Some('}') {
        return Ok(map);
    }
    loop {
        let key = sc.parse_string()?;
        sc.expect(':')?;
        if let Some(v) = sc.parse_value()? {
            map.insert(key, v);
        }
        sc.skip_ws();
        match sc.peek() {
            Some(',') => {
                sc.pos += 1;
            }
            Some('}') => {
                sc.pos += 1;
                break;
            }
            _ => bail!("mock-json: expected ',' or '}}'"),
        }
    }
    Ok(map)
}

fn build_options(
    trace_jni: bool,
    trace_libc: bool,
    trace_asm: bool,
    max_insns: u64,
    mock_specs: &[String],
    mock_json: &Option<PathBuf>,
    watch: Option<&str>,
) -> Result<EmulatorOptions> {
    let mut by_key: HashMap<String, MockValue> = HashMap::new();
    for spec in mock_specs {
        let (key, value) = spec
            .rsplit_once('=')
            .with_context(|| format!("--mock expects KEY=VALUE, got {spec:?}"))?;
        by_key.insert(key.trim().to_string(), parse_mock_value(value));
    }
    if let Some(path) = mock_json {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read mock json {}", path.display()))?;
        by_key.extend(parse_mock_json(&text)?);
    }
    let watch_addr = match watch {
        Some(s) => Some(parse_u64_radix(s)?),
        None => None,
    };
    Ok(EmulatorOptions {
        trace_jni,
        trace_libc,
        trace_asm,
        max_insns,
        mock: ohmyso::jni::MockConfig { by_key },
        watch: watch_addr,
    })
}

fn load_info(path: &PathBuf) -> Result<ElfInfo> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    ElfInfo::parse(bytes)
        .with_context(|| format!("{} is not a 64-bit AArch64 ELF .so", path.display()))
}

fn hexdump(addr: u64, data: &[u8]) -> String {
    let mut out = String::new();
    for (row, chunk) in data.chunks(16).enumerate() {
        let base = addr + (row * 16) as u64;
        out.push_str(&format!("{base:08x}  "));
        for i in 0..16 {
            match chunk.get(i) {
                Some(b) => out.push_str(&format!("{b:02x} ")),
                None => out.push_str("   "),
            }
            if i == 7 {
                out.push(' ');
            }
        }
        out.push_str(" |");
        for b in chunk {
            out.push(if (0x20..0x7f).contains(b) {
                *b as char
            } else {
                '.'
            });
        }
        out.push_str("|\n");
    }
    out
}

/// One-line crash fingerprint for summaries: prefer the fault line,
/// else the PC token, else the error's first line.
fn crash_key(e: &dyn std::fmt::Display) -> String {
    let s = e.to_string();
    for line in s.lines() {
        if line.starts_with("fault:") {
            return line.trim().to_string();
        }
    }
    for line in s.lines() {
        if let Some(pc) = line.split_whitespace().find(|t| t.starts_with("PC=")) {
            return pc.to_string();
        }
    }
    s.lines().next().unwrap_or("crash").to_string()
}

fn format_return(emu: &Emulator, ret: u64, spec: &str) -> Result<String> {
    let s = spec.trim().to_ascii_lowercase();
    if let Some(rest) = s.strip_prefix("hexdump") {
        let n: usize = rest.trim_start_matches(':').trim().parse().unwrap_or(64);
        let data = emu
            .read_mem(ret, n)
            .with_context(|| format!("cannot read {n} bytes at return address {ret:#x}"))?;
        return Ok(format!("\n{}", hexdump(ret, &data)));
    }
    Ok(match s.as_str() {
        "void" => format!("void (x0={ret:#x})"),
        "int" | "i64" => format!("{} ({ret:#x})", ret as i64),
        "i32" => format!("{} ({:#x})", ret as u32 as i32, ret as u32),
        "hex" | "ptr" | "pointer" => format!("{ret:#x}"),
        "bool" => format!("{}", ret != 0),
        "jstring" => match emu.jni_string(ret) {
            Some(v) => format!("{v:?}"),
            None => bail!(
                "return handle {ret:#x} is not a known jstring \
                 (try --ret hex, or check --trace-jni output)"
            ),
        },
        "jbytearray" | "bytes" => match emu.jni_bytes(ret) {
            Some(v) => format!("len={}\n{}", v.len(), hex::encode(&v)),
            None => bail!("return handle {ret:#x} is not a known jbyteArray"),
        },
        "cstring" | "str" => format!("{:?}", emu.read_cstr(ret)),
        _ => bail!(
            "unknown --ret {spec:?} (expected void|int|i32|hex|bool|jstring|jbytearray|cstring|hexdump:N)"
        ),
    })
}

/// Printable-string sweep used by `doctor` (solver triage pass).
fn interesting_strings(bytes: &[u8], limit: usize) -> Vec<String> {
    const KEYWORDS: &[&str] = &[
        "Java_",
        "/proc/",
        "ptrace",
        "TracerPid",
        "frida",
        "magisk",
        "root",
        "xposed",
        "substrate",
        "signature",
        "sha256",
        "md5",
        "decrypt",
        "encrypt",
        "http",
        "cert",
        "JNI_OnLoad",
        "RegisterNatives",
        "android",
        "debug",
        "emulator",
        "qemu",
        "goldfish",
    ];
    let mut out: Vec<String> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let flush = |cur: &Vec<u8>, out: &mut Vec<String>| {
        if cur.len() >= 4 {
            if let Ok(s) = std::str::from_utf8(cur) {
                let lower = s.to_ascii_lowercase();
                if KEYWORDS
                    .iter()
                    .any(|k| lower.contains(&k.to_ascii_lowercase()))
                {
                    if !out.iter().any(|x| x == s) {
                        out.push(s.to_string());
                    }
                }
            }
        }
    };
    for &b in bytes {
        if (0x20..0x7f).contains(&b) {
            cur.push(b);
        } else {
            flush(&cur, &mut out);
            cur.clear();
            if out.len() >= limit {
                break;
            }
        }
    }
    if out.len() < limit {
        flush(&cur, &mut out);
    }
    out
}

// ---------------------------------------------------------------------------
// info / doctor

fn cmd_info(path: &PathBuf) -> Result<()> {
    let info = load_info(path)?;
    println!("== {} ==", path.display());
    println!(
        "arch: {} (e_machine={}, entry={:#x})",
        if info.is_64 { "ELF64" } else { "ELF32" },
        info.machine,
        info.entry
    );
    println!("needed: {:?}", info.needed);
    println!("\nsegments (PT_LOAD):");
    for seg in &info.segments {
        println!(
            "  {} vaddr={:#x} offset={:#x} filesz={:#x} memsz={:#x} align={:#x}",
            seg.flags_str(),
            seg.p_vaddr,
            seg.p_offset,
            seg.p_filesz,
            seg.p_memsz,
            seg.p_align
        );
    }
    println!("\nsections ({}):", info.section_names.len());
    for (i, name) in info.section_names.iter().enumerate() {
        if !name.is_empty() {
            println!("  [{i}] {name}");
        }
    }
    println!(
        "\n.init_array: {} entr{}",
        info.init_array.len(),
        if info.init_array.len() == 1 {
            "y"
        } else {
            "ies"
        }
    );
    for raw in &info.init_array {
        println!("  {raw:#x} (guest {:#x})", info.guest_addr(*raw));
    }
    let mut java = info.java_exports();
    java.sort();
    println!("\nJava_* exports ({}):", java.len());
    for name in &java {
        println!("  {name} @ {:#x}", info.guest_addr(info.exports[name]));
    }
    let mut others: Vec<String> = info
        .exports
        .keys()
        .filter(|n| !n.starts_with("Java_"))
        .cloned()
        .collect();
    others.sort();
    println!("\nother exports ({}):", others.len());
    for name in others.iter().take(50) {
        println!("  {name} @ {:#x}", info.guest_addr(info.exports[name]));
    }
    if others.len() > 50 {
        println!("  ... (+{} more)", others.len() - 50);
    }
    println!("\nimports ({}):", info.imports.len());
    for name in &info.imports {
        println!("  {name}");
    }
    let mut reloc_counts: HashMap<u32, usize> = HashMap::new();
    for r in &info.relocations {
        *reloc_counts.entry(r.r_type).or_insert(0) += 1;
    }
    println!("\nrelocations ({} total):", info.relocations.len());
    let mut types: Vec<(u32, usize)> = reloc_counts.into_iter().collect();
    types.sort_by_key(|(t, _)| *t);
    for (t, c) in types {
        println!("  {} x{c}", reloc_type_name(t));
    }
    let flags = classify_imports(&info.imports);
    if !flags.is_empty() {
        println!("\ntriage flags:");
        for f in &flags {
            println!("  [{}] {} — {}", f.category, f.symbol, f.note);
        }
    }
    println!(
        "\nhints: JNI_OnLoad={} JavaExports={} init_array={}",
        info.has_jni_onload(),
        java.len(),
        info.init_array.len()
    );
    Ok(())
}

fn cmd_doctor(path: &PathBuf) -> Result<()> {
    let info = load_info(path)?;
    println!("== doctor: {} ==", path.display());
    println!(
        "arch=ELF{} EM_AARCH64({}) segments={} sections={} needed={:?}",
        if info.is_64 { 64 } else { 32 },
        info.machine,
        info.segments.len(),
        info.section_names.len(),
        info.needed
    );
    println!(
        "JNI_OnLoad: {} | Java_* exports: {} | .init_array: {} entr{} | imports: {} | relocations: {}",
        if info.has_jni_onload() { "YES" } else { "no" },
        info.java_exports().len(),
        info.init_array.len(),
        if info.init_array.len() == 1 {
            "y"
        } else {
            "ies"
        },
        info.imports.len(),
        info.relocations.len()
    );
    let flags = classify_imports(&info.imports);
    if !flags.is_empty() {
        println!("\nrisk / behaviour flags:");
        for f in &flags {
            println!("  [{}] {} — {}", f.category, f.symbol, f.note);
        }
    }
    let hits = interesting_strings(&info.bytes, 40);
    if !hits.is_empty() {
        println!("\ninteresting strings:");
        for s in &hits {
            println!("  {s}");
        }
    }
    println!("\nexperiment plan:");
    let p = path.display();
    println!("  1) discovery (init_array + JNI_OnLoad + RegisterNatives harvest):");
    println!(
        "       ohmyso run {p} --run-init --jni-onload --func JNI_OnLoad --trace-jni --trace-libc"
    );
    println!("  2) automated loop (discover + try every Java_*/native in isolation):");
    println!("       ohmyso solve {p}");
    let java = info.java_exports();
    if let Some(first) = java.first() {
        println!("  3) single-shot JNI call, decode as jstring:");
        println!("       ohmyso run {p} --func {first} --jni --ret jstring --args str:\"test\"");
        println!(
            "     seed inputs: --args int:42, --args hex:0x1337, --args bytes:deadbeef, --args file:in.bin"
        );
    } else {
        println!("  3) no Java_* exports — call by offset, e.g.:");
        println!("       ohmyso run {p} --offset 0x1000 --args int:1 --ret hexdump:64");
    }
    println!("  4) look at the code, then watch the data change:");
    println!("       ohmyso disasm {p} --func <fn> --count 32");
    println!("       ohmyso run {p} --func <fn> --jni --diff-data --args ...");
    println!("  5) mutate the interesting input (deterministic, replayable):");
    println!("       ohmyso fuzz {p} --func <fn> --jni --args bytes:00112233 --count 64 --seed 1");
    if !info.init_array.is_empty() {
        println!(
            "  note: {} .init_array entr{} — run --run-init before trusting results (decryptors live there).",
            info.init_array.len(),
            if info.init_array.len() == 1 {
                "y"
            } else {
                "ies"
            }
        );
    }
    if info.has_jni_onload() {
        println!(
            "  note: JNI_OnLoad present — natives may be RegisterNatives-registered; `solve` harvests them."
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// strings / symbols / dump / disasm

fn cmd_strings(
    path: &PathBuf,
    min_len: usize,
    keyword: Option<String>,
    limit: usize,
) -> Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let kw = keyword.as_ref().map(|k| k.to_ascii_lowercase());
    let mut shown = 0usize;
    let mut run_start = 0usize;
    let mut i = 0usize;
    let flush = |bytes: &[u8]| -> Option<String> {
        if bytes.len() >= min_len {
            let s = String::from_utf8_lossy(bytes).into_owned();
            if let Some(k) = &kw {
                if !s.to_ascii_lowercase().contains(k.as_str()) {
                    return None;
                }
            }
            Some(s)
        } else {
            None
        }
    };
    while i <= bytes.len() {
        let printable = i < bytes.len() && (0x20..=0x7e).contains(&bytes[i]);
        if !printable {
            if let Some(s) = flush(&bytes[run_start..i]) {
                println!("{run_start:#x}:  {s}");
                shown += 1;
                if shown >= limit {
                    break;
                }
            }
            run_start = i + 1;
        }
        i += 1;
    }
    eprintln!("[strings] {shown} shown (limit {limit})");
    Ok(())
}

fn cmd_symbols(path: &PathBuf, pattern: Option<String>) -> Result<()> {
    let info = load_info(path)?;
    let matches = |name: &str| match &pattern {
        Some(p) => name.contains(p.as_str()),
        None => true,
    };
    let mut exports: Vec<&String> = info.exports.keys().collect();
    exports.sort();
    let mut shown = 0usize;
    for name in &exports {
        if matches(name) {
            println!("E  {name} @ {:#x}", info.guest_addr(info.exports[*name]));
            shown += 1;
        }
    }
    for name in &info.imports {
        if matches(name) {
            println!("I  {name}");
            shown += 1;
        }
    }
    eprintln!("[symbols] {shown} shown");
    Ok(())
}

fn cmd_dump(
    path: &PathBuf,
    offset: String,
    len: usize,
    run_init: bool,
    func: Option<String>,
    call_addr: Option<String>,
) -> Result<()> {
    let info = load_info(path)?;
    let mut emu = Emulator::new(info, EmulatorOptions::default())?;
    if run_init {
        emu.run_init().map_err(|e| anyhow::anyhow!("run_init failed: {e}"))?;
    }
    if let Some(fname) = &func {
        if let Some(addr) = emu.resolve(fname) {
            emu.call(addr, &ohmyso::emulator::ArgRegs::default())
                .map_err(|e| anyhow::anyhow!("call {fname} failed: {e}"))?;
        } else {
            bail!("symbol {fname:?} not found");
        }
    } else if let Some(off) = &call_addr {
        let raw = parse_offset_str(off)?;
        let guest = emu.guest_offset(raw);
        emu.call(guest, &ohmyso::emulator::ArgRegs::default())
            .map_err(|e| anyhow::anyhow!("call {off} failed: {e}"))?;
    }
    let raw = parse_offset_str(&offset)?;
    let guest = emu.guest_offset(raw);
    let data = emu.read_mem(guest, len)
        .with_context(|| format!("cannot read {len} bytes at {guest:#x}"))?;
    print!("{}", hexdump(guest, &data));
    Ok(())
}

fn cmd_disasm(
    path: &PathBuf,
    func: Option<String>,
    offset: Option<String>,
    count: usize,
) -> Result<()> {
    let info = load_info(path)?;
    let guest: u64 = if let Some(fname) = &func {
        info.export_guest(fname).ok_or_else(|| {
            anyhow::anyhow!(
                "symbol {fname:?} not exported. Java_*: {:?}",
                info.java_exports()
            )
        })?
    } else if let Some(off) = &offset {
        let raw = parse_offset_str(off)?;
        if raw >= BINARY_BASE && raw < STOP_ADDR {
            raw
        } else {
            info.guest_addr(raw)
        }
    } else {
        bail!("--func <symbol> or --offset <hex> is required")
    };
    let raw = guest.wrapping_sub(info.load_bias);
    let bytes = info
        .read_at_vaddr(raw, count.saturating_mul(4))
        .ok_or_else(|| {
            anyhow::anyhow!(
                "address {guest:#x} (elf {raw:#x}) is not inside any PT_LOAD file range"
            )
        })?;
    use capstone::arch::BuildsCapstone;
    let cs = capstone::Capstone::new()
        .arm64()
        .mode(capstone::arch::arm64::ArchMode::Arm)
        .detail(false)
        .build()
        .map_err(|e| anyhow::anyhow!("capstone init failed: {e:?}"))?;
    let insns = cs
        .disasm_all(&bytes, guest)
        .map_err(|e| anyhow::anyhow!("disasm failed: {e:?}"))?;
    if insns.is_empty() {
        bail!(
            "no instructions decoded at {guest:#x} (bytes: {})",
            hex::encode(&bytes[..bytes.len().min(16)])
        );
    }
    for insn in insns.iter().take(count) {
        let hexbytes: Vec<String> = insn.bytes().iter().map(|b| format!("{b:02x}")).collect();
        println!(
            "{:#x}:  {:<11} {:<10} {}",
            insn.address(),
            hexbytes.join(" "),
            insn.mnemonic().unwrap_or("?"),
            insn.op_str().unwrap_or("")
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// run

fn print_discovered(emu: &Emulator, already: usize) {
    let natives = emu.discovered_natives();
    for n in natives.iter().skip(already) {
        let raw = n.addr.wrapping_sub(emu.info().load_bias);
        println!(
            "  [native] {} {}{} @ guest {:#x} (elf vaddr {:#x})",
            n.class, n.name, n.sig, n.addr, raw
        );
        let sugg = ohmyso::jni::suggest_args_cli(&n.sig);
        if !sugg.is_empty() {
            println!("      suggested: {sugg}   (with --jni)");
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn cmd_run(
    path: &PathBuf,
    func: Option<String>,
    offset: Option<String>,
    jni: bool,
    args: Vec<String>,
    ret_spec: String,
    run_init: bool,
    jni_onload: bool,
    trace_jni: bool,
    trace_libc: bool,
    trace_asm: bool,
    max_insns: u64,
    mock: Vec<String>,
    mock_json: Option<PathBuf>,
    diff_data: bool,
    repeat: u64,
    watch: Option<String>,
) -> Result<()> {
    if repeat == 0 || repeat > 100_000 {
        bail!("--repeat must be in 1..=100000, got {repeat}");
    }
    let cli_args: Vec<CliArg> = args
        .iter()
        .map(|t| parse_cli_arg(t))
        .collect::<Result<_>>()?;
    let opts = build_options(
        trace_jni, trace_libc, trace_asm, max_insns, &mock, &mock_json, watch.as_deref(),
    )?;
    let info = load_info(path)?;
    let mut emu = Emulator::new(info, opts)?;

    if run_init {
        if let Err(e) = emu.run_init() {
            eprintln!("[ohmyso] WARNING: .init_array failed ({e}); continuing anyway");
        }
    }
    let mut natives_printed = 0usize;
    if jni_onload {
        match emu.call_jni_onload() {
            Ok(out) => {
                println!(
                    "JNI_OnLoad -> {:#x} (JNI version {:#x}, {} insns)",
                    out.ret, out.ret, out.insns
                );
            }
            Err(e) => eprintln!("[ohmyso] WARNING: JNI_OnLoad call failed: {e}"),
        }
        natives_printed = emu.discovered_natives().len();
        if natives_printed > 0 {
            println!("discovered natives:");
            print_discovered(&emu, 0);
        }
    }

    // Resolve the target.
    let is_onload_target = func.as_deref() == Some("JNI_OnLoad");
    let (addr, func_label) = if let Some(fname) = &func {
        if fname == "JNI_OnLoad" {
            (
                emu.info().export_guest("JNI_OnLoad").ok_or_else(|| {
                    anyhow::anyhow!("JNI_OnLoad not exported by {}", path.display())
                })?,
                fname.clone(),
            )
        } else {
            let bare = fname.strip_prefix("native:").unwrap_or(fname.as_str());
            match emu.resolve(bare) {
                Some(a) => (a, fname.clone()),
                None => {
                    let mut hint = format!(
                        "symbol {fname:?} not found. Java_* exports: {:?}",
                        emu.info().java_exports()
                    );
                    let natives = emu.discovered_natives();
                    if !natives.is_empty() {
                        hint.push_str(&format!(
                            "; discovered natives: {:?}",
                            natives.iter().map(|n| n.name.clone()).collect::<Vec<_>>()
                        ));
                    }
                    bail!("{hint}")
                }
            }
        }
    } else if let Some(off) = &offset {
        let raw = parse_offset_str(off)?;
        (emu.guest_offset(raw), format!("offset {off}"))
    } else {
        bail!(
            "--func <symbol> or --offset <hex> is required (see `ohmyso info {}`)",
            path.display()
        );
    };

    // Build register payload.
    let arg_regs = if is_onload_target {
        let mut user = emu.materialize_args(&cli_args, false)?;
        let mut x = vec![emu.java_vm_addr(), 0];
        x.append(&mut user.x);
        user.x = x;
        user
    } else {
        emu.materialize_args(&cli_args, jni)?
    };

    let snapshot_before = if diff_data {
        Some(emu.snapshot_writable())
    } else {
        None
    };
    let mut outcome = None;
    for iter in 0..repeat {
        let out = emu.call(addr, &arg_regs)?;
        if repeat > 1 {
            println!(
                "[iter {iter}] {func_label} -> {:#x} ({} insns)",
                out.ret, out.insns
            );
        }
        outcome = Some(out);
    }
    let outcome = outcome.expect("repeat >= 1");
    if let Some(reason) = &outcome.stopped {
        println!("[ohmyso] stopped early: {reason}");
    }
    if let Some(before) = &snapshot_before {
        let diffs = emu.diff_snapshot(before);
        if diffs.is_empty() {
            println!("[diff] no writable-segment bytes changed");
        } else {
            println!("[diff] {} changed run(s):", diffs.len());
            for (addr, old, new) in &diffs {
                let show = |v: &[u8]| {
                    let take = v.len().min(32);
                    let suffix = if v.len() > take { "…" } else { "" };
                    format!("{}{suffix}", hex::encode(&v[..take]))
                };
                println!(
                    "  {addr:#x} ({} bytes): {} -> {}",
                    old.len(),
                    show(old),
                    show(new)
                );
            }
        }
    }
    let new_natives = emu.discovered_natives().len();
    if new_natives > natives_printed {
        println!("discovered natives:");
        print_discovered(&emu, natives_printed);
    }
    let decoded = format_return(&emu, outcome.ret, &ret_spec)?;
    println!(
        "{func_label} @ {addr:#x} -> {decoded}   [x0={:#x}, {} insns]",
        outcome.ret, outcome.insns
    );
    let _ = BINARY_BASE;
    Ok(())
}

// ---------------------------------------------------------------------------
// fuzz: deterministic mutation rounds, fresh emulator each

#[allow(clippy::too_many_arguments)]
fn cmd_fuzz(
    path: &PathBuf,
    func: Option<String>,
    offset: Option<String>,
    jni: bool,
    args: Vec<String>,
    count: u64,
    seed: u64,
    run_init: bool,
    jni_onload: bool,
    trace_jni: bool,
    trace_libc: bool,
    trace_asm: bool,
    max_insns: u64,
    mock: Vec<String>,
    mock_json: Option<PathBuf>,
) -> Result<()> {
    if count == 0 || count > 100_000 {
        bail!("--count must be in 1..=100000, got {count}");
    }
    let cli_args: Vec<CliArg> = args
        .iter()
        .map(|t| parse_cli_arg(t))
        .collect::<Result<_>>()?;
    // The last mutable (str/bytes/file) argument is the mutation target.
    let idx = cli_args
        .iter()
        .rposition(|a| matches!(a, CliArg::Str(_) | CliArg::Bytes(_) | CliArg::File(_)))
        .ok_or_else(|| anyhow::anyhow!("fuzz needs a str:/bytes:/file: argument to mutate"))?;
    let base: Vec<u8> = match &cli_args[idx] {
        CliArg::Str(s) => s.as_bytes().to_vec(),
        CliArg::Bytes(b) => b.clone(),
        CliArg::File(p) => {
            std::fs::read(p).with_context(|| format!("cannot read {}", p.display()))?
        }
        _ => unreachable!(),
    };
    let opts = build_options(
        trace_jni, trace_libc, trace_asm, max_insns, &mock, &mock_json, None,
    )?;
    let info = load_info(path)?;
    println!(
        "[fuzz] target arg #{idx} ({} bytes), seed={seed}, rounds={count}",
        base.len()
    );

    let resolve_target = |emu: &Emulator| -> Result<u64> {
        if let Some(fname) = &func {
            if fname == "JNI_OnLoad" {
                return emu.info().export_guest("JNI_OnLoad").ok_or_else(|| {
                    anyhow::anyhow!("JNI_OnLoad not exported by {}", path.display())
                });
            }
            let bare = fname.strip_prefix("native:").unwrap_or(fname.as_str());
            return emu.resolve(bare).ok_or_else(|| {
                anyhow::anyhow!(
                    "symbol {fname:?} not found. Java_* exports: {:?}",
                    emu.info().java_exports()
                )
            });
        }
        if let Some(off) = &offset {
            return Ok(emu.guest_offset(parse_offset_str(off)?));
        }
        bail!("--func <symbol> or --offset <hex> is required")
    };

    let mut summary: HashMap<String, usize> = HashMap::new();
    for round in 0..count {
        let mutated = ohmyso::fuzz::mutate(&base, seed, round);
        let mut template = cli_args.clone();
        template[idx] = match &cli_args[idx] {
            // Preserve the kind: jstring stays a (lossy) string, raw buffers stay raw.
            CliArg::Str(_) if jni => CliArg::Str(String::from_utf8_lossy(&mutated).into_owned()),
            _ => CliArg::Bytes(mutated.clone()),
        };
        let shown_hex: String = hex::encode(&mutated[..mutated.len().min(32)]);

        let mut emu = match Emulator::new(info.clone(), opts.clone()) {
            Ok(e) => e,
            Err(e) => {
                println!("[fuzz {round}] LOAD-FAIL {e}");
                *summary.entry("load-fail".into()).or_insert(0) += 1;
                continue;
            }
        };
        if run_init {
            if let Err(e) = emu.run_init() {
                eprintln!("[fuzz] WARNING: .init_array failed ({e}); continuing");
            }
        }
        if jni_onload {
            if let Err(e) = emu.call_jni_onload() {
                eprintln!("[fuzz] WARNING: JNI_OnLoad failed ({e}); continuing");
            }
        }
        let addr = match resolve_target(&emu) {
            Ok(a) => a,
            Err(e) => {
                if round == 0 {
                    return Err(e);
                }
                println!("[fuzz {round}] UNRESOLVED {e}");
                *summary.entry("unresolved".into()).or_insert(0) += 1;
                continue;
            }
        };
        let arg_regs = if func.as_deref() == Some("JNI_OnLoad") {
            let mut user = emu.materialize_args(&template, false)?;
            let mut x = vec![emu.java_vm_addr(), 0];
            x.append(&mut user.x);
            user.x = x;
            user
        } else {
            match emu.materialize_args(&template, jni) {
                Ok(r) => r,
                Err(e) => {
                    println!("[fuzz {round}] ARG-FAIL {e}");
                    *summary.entry("arg-fail".into()).or_insert(0) += 1;
                    continue;
                }
            }
        };
        match emu.call(addr, &arg_regs) {
            Ok(outcome) => {
                let key = if outcome.stopped.is_some() {
                    "stopped".to_string()
                } else if let Some(s) = emu.jni_string(outcome.ret) {
                    format!("ok:jstring={:?}", &s[..s.len().min(60)])
                } else {
                    format!("ok:{:#x}", outcome.ret)
                };
                println!(
                    "[fuzz {round}] {key} ({} insns) mutated={shown_hex}",
                    outcome.insns
                );
                *summary.entry(key).or_insert(0) += 1;
            }
            Err(e) => {
                let key = format!("crash:{}", crash_key(&e));
                println!("[fuzz {round}] CRASH {key} mutated={shown_hex}");
                *summary.entry(key).or_insert(0) += 1;
            }
        }
    }
    println!("\n[fuzz] summary (seed={seed}):");
    let mut rows: Vec<(String, usize)> = summary.into_iter().collect();
    rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    for (key, n) in rows {
        println!("  {n:>4}x  {key}");
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// apk: take the whole APK (libs fingerprint + DEX sigs; extract/solve one)

fn cmd_apk(
    path: &PathBuf,
    extract: Option<PathBuf>,
    solve_pat: Option<String>,
    session: bool,
    batch_solve: bool,
) -> Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let libs = ohmyso::apk::list_arm64_libs(&bytes)
        .map_err(|e| anyhow::anyhow!("{e}"))
        .with_context(|| format!("{} is not a readable APK/ZIP", path.display()))?;
    println!("== apk: {} ({} arm64 .so) ==", path.display(), libs.len());
    for lib in &libs {
        let info = &lib.info;
        println!(
            "  {} ({} KiB)  Java_*={} JNI_OnLoad={} init={} imports={} relocs={}",
            lib.entry,
            lib.size / 1024,
            info.java_exports().len(),
            info.has_jni_onload(),
            info.init_array.len(),
            info.imports.len(),
            info.relocations.len()
        );
    }
    let dexes = ohmyso::apk::dex_infos(&bytes);
    if !dexes.is_empty() {
        let total: usize = dexes.iter().map(|d| d.methods.len()).sum();
        println!(
            "[apk] {} dex file(s), {} method signatures recovered",
            dexes.len(),
            total
        );
    }
    if let Some(dir) = &extract {
        std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        for lib in &libs {
            let base = lib.entry.rsplit('/').next().unwrap_or(&lib.entry);
            let dest = dir.join(base);
            std::fs::write(&dest, &lib.info.bytes)
                .with_context(|| format!("cannot write {}", dest.display()))?;
            println!("[apk] extracted -> {}", dest.display());
        }
    }
    let sigs = ohmyso::apk::sig_map(&bytes);

    /// Solve one lib (bytes already extracted) via a subprocess,
    /// returning (ok, crashed, targets_trialled).
    fn solve_lib_bytes(
        lib_bytes: &[u8],
        entry: &str,
        _sigs: &std::collections::HashMap<(String, String), String>,
        _session: bool,
    ) -> Result<(usize, usize, usize)> {
        let base = entry.rsplit('/').next().unwrap_or("lib.so").to_string();
        let out = std::env::temp_dir().join(format!("ohmyso-apk-{base}"));
        std::fs::write(&out, lib_bytes)
            .map_err(|e| anyhow::anyhow!("cannot write temp {e}"))?;
        let me = std::env::current_exe()
            .unwrap_or_else(|_| std::path::PathBuf::from("ohmyso"));
        let output = std::process::Command::new(me)
            .arg("solve")
            .arg(&out)
            .arg("--session")
            .arg("--max-trials")
            .arg("64")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .output()
            .map_err(|e| anyhow::anyhow!("solve subprocess failed: {e}"))?;
        let text = String::from_utf8_lossy(&output.stdout);
        let mut ok = 0usize;
        let mut crashed = 0usize;
        let mut targets = 0usize;
        for line in text.lines() {
            if line.contains(" trialling ") {
                // parse "[session] 37 target(s) grouped by class"
                if let Some(n) = line
                    .split_whitespace()
                    .next()
                    .and_then(|w| w.trim_end_matches("target(s)").parse::<usize>().ok())
                {
                    targets = n;
                }
            }
            let is_crash = line.contains("CRASH") || line.contains("stopped:");
            let is_result = line.contains("-> 0x") || line.contains(" jstring=");
            if is_result {
                if is_crash {
                    crashed += 1;
                } else {
                    ok += 1;
                }
            }
        }
        eprintln!("[apk] {entry}: ok={ok} crashed={crashed} targets={targets}");
        Ok((ok, crashed, targets))
    }

    if batch_solve {
        println!(
            "\n[batch-solve] session-mode solve on {} arm64 lib(s)",
            libs.len()
        );
        let mut total_ok = 0usize;
        let mut total_crashed = 0usize;
        let mut total_targets = 0usize;
        for lib in &libs {
            match solve_lib_bytes(&lib.info.bytes, &lib.entry, &sigs, session) {
                Ok((ok, crashed, targets)) => {
                    total_ok += ok;
                    total_crashed += crashed;
                    total_targets += targets;
                }
                Err(e) => {
                    eprintln!("[apk] {} solve setup failed: {e}", lib.entry);
                }
            }
        }
        println!(
            "\n[batch-solve] aggregate: {} ok, {} crashed, {} targets across {} lib(s)",
            total_ok,
            total_crashed,
            total_targets,
            libs.len()
        );
        return Ok(());
    }

    if let Some(pat) = &solve_pat {
        let Some(lib) = libs.iter().find(|l| l.entry.contains(pat.as_str())) else {
            bail!(
                "no arm64 lib matching {pat:?}. Entries: {:?}",
                libs.iter().map(|l| l.entry.clone()).collect::<Vec<_>>()
            );
        };
        println!("[apk] solving {} (DEX signatures wired in)", lib.entry);
        let _ = solve_lib_bytes(&lib.info.bytes, &lib.entry, &sigs, session);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// solve: discovery + isolated trials

#[allow(clippy::too_many_arguments)]
fn cmd_solve(
    path: &PathBuf,
    args: Vec<String>,
    no_init: bool,
    no_try_exports: bool,
    session: bool,
    max_trials: usize,
    trace_jni: bool,
    trace_libc: bool,
    trace_asm: bool,
    max_insns: u64,
    mock: Vec<String>,
    mock_json: Option<PathBuf>,
    dex_sigs: std::collections::HashMap<(String, String), String>,
) -> Result<()> {
    let cli_args: Vec<CliArg> = args
        .iter()
        .map(|t| parse_cli_arg(t))
        .collect::<Result<_>>()?;
    let opts = build_options(
        trace_jni, trace_libc, trace_asm, max_insns, &mock, &mock_json, None,
    )?;
    let info0 = load_info(path)?;

    println!("== solve: {} ==", path.display());
    println!(
        "fingerprint: Java_*={} JNI_OnLoad={} init_array={} imports={}",
        info0.java_exports().len(),
        info0.has_jni_onload(),
        info0.init_array.len(),
        info0.imports.len()
    );

    // ---- discovery phase -------------------------------------------------
    let discovered;
    let java_surface: Vec<String>;
    {
        let mut emu = Emulator::new(info0.clone(), opts.clone())?;
        if !no_init {
            if let Err(e) = emu.run_init() {
                eprintln!("[solve] WARNING: .init_array failed ({e}); continuing");
            }
        }
        if info0.has_jni_onload() {
            match emu.call_jni_onload() {
                Ok(out) => println!("[solve] JNI_OnLoad -> {:#x} ({} insns)", out.ret, out.insns),
                Err(e) => eprintln!("[solve] WARNING: JNI_OnLoad failed: {e}"),
            }
        } else {
            println!("[solve] no JNI_OnLoad export; skipping registration harvest");
        }
        discovered = emu.discovered_natives();
        java_surface = emu.jni_calls_log();
    }
    if !java_surface.is_empty() {
        println!("\nJava API surface touched during discovery:");
        let mut seen = std::collections::HashSet::new();
        for line in &java_surface {
            if seen.insert(line.clone()) {
                println!("  {line}");
            }
        }
    }
    if !discovered.is_empty() {
        println!("\ndiscovered natives (RegisterNatives):");
        for n in &discovered {
            println!("  {}#{}{} @ guest {:#x}", n.class, n.name, n.sig, n.addr);
            let sugg = ohmyso::jni::suggest_args_cli(&n.sig);
            if !sugg.is_empty() {
                println!("      suggested: {sugg}   (with --jni)");
            }
        }
    }

    if no_try_exports {
        println!("\n[solve] --no-try-exports: discovery only, done.");
        return Ok(());
    }

    // ---- trial phase (fresh emulator per target) ---------------------------
    #[derive(Clone)]
    struct Target {
        label: String,
        addr: u64,
        /// JNI signature for RegisterNatives-discovered natives.
        sig: Option<String>,
        /// Owning class path (for --session grouping).
        class: String,
        /// Method name (last JNI name segment / registered name).
        method: String,
    }
    let mut targets: Vec<Target> = Vec::new();
    for name in info0.java_exports() {
        if let Some(addr) = info0.export_guest(&name) {
            let rest = name.strip_prefix("Java_").unwrap_or(&name);
            let segs: Vec<&str> = rest.split('_').collect();
            let (class, method) = if segs.len() >= 2 {
                (
                    segs[..segs.len() - 1].join("/"),
                    segs[segs.len() - 1].to_string(),
                )
            } else {
                (rest.to_string(), rest.to_string())
            };
            let sig = dex_sigs.get(&(class.clone(), method.clone())).cloned();
            targets.push(Target {
                label: name,
                addr,
                sig,
                class,
                method,
            });
        }
    }
    for n in &discovered {
        targets.push(Target {
            label: format!("{} (native)", n.name),
            addr: n.addr,
            sig: Some(n.sig.clone()),
            class: n.class.clone(),
            method: n.name.clone(),
        });
    }
    if targets.is_empty() {
        println!("\n[solve] no Java_* exports and no discovered natives to trial.");
        println!(
            "          try: ohmyso run {} --offset 0x<addr>",
            path.display()
        );
        return Ok(());
    }
    if session {
        // ---- session phase: one emulator per class, Create first, then the
        // rest with the created native pointer (JNI field storage holds it
        // for GetLongField-style access; (J…) signatures also receive it as
        // their first argument). This is the create->use chain real Android
        // code follows.
        println!(
            "\n[session] {} target(s) grouped by class (create->use chaining):",
            targets.len().min(max_trials)
        );
        let mut group_order: Vec<String> = Vec::new();
        let mut groups: HashMap<String, Vec<Target>> = HashMap::new();
        for t in targets.iter().cloned() {
            if !groups.contains_key(&t.class) {
                group_order.push(t.class.clone());
            }
            groups.entry(t.class.clone()).or_default().push(t);
        }
        let mut ok = 0usize;
        let mut crashed = 0usize;
        let mut trialled = 0usize;
        // Cross-class seeding: objects are often created by one class's
        // nativeCreate and consumed by another class's methods (e.g.
        // AccountManager creates, Account consumes). Seed each group with
        // the most recently created pointer.
        let mut last_created: Option<u64> = None;
        'groups: for class in &group_order {
            if trialled >= max_trials {
                break;
            }
            let mut members = groups[class].clone();
            members.sort_by_key(|t| {
                let m = t.method.to_ascii_lowercase();
                if m.contains("create") {
                    0
                } else if m.contains("destroy") {
                    2
                } else {
                    1
                }
            });
            println!("[session] class {class} ({} methods)", members.len());
            let mut emu = match Emulator::new(info0.clone(), opts.clone()) {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("[session] {class} load failed: {e}");
                    continue;
                }
            };
            if !no_init {
                if let Err(e) = emu.run_init() {
                    eprintln!("[session] {class} init failed ({e}); continuing");
                }
            }
            if info0.has_jni_onload() {
                if let Err(e) = emu.call_jni_onload() {
                    eprintln!("[session] {class} JNI_OnLoad failed ({e}); continuing");
                }
            }
            // Seed from a previous group's create/find only when this group
            // has consumers but no create of its own (e.g. Account after
            // AccountManager). Destroy-only groups stay unseeded: feeding
            // them a foreign pointer is worse than null.
            let group_has_create = members
                .iter()
                .any(|t| t.method.to_ascii_lowercase().contains("create"));
            let group_has_consumer = members.iter().any(|t| {
                let m = t.method.to_ascii_lowercase();
                !m.contains("create") && !m.contains("destroy")
            });
            let mut created_ptr: Option<u64> = if !group_has_create && group_has_consumer {
                last_created
            } else {
                None
            };
            for target in &members {
                if trialled >= max_trials {
                    break 'groups;
                }
                trialled += 1;
                let is_create = target.method.to_ascii_lowercase().contains("create");
                let trial_args: Vec<CliArg> = if !cli_args.is_empty() {
                    cli_args.clone()
                } else if let Some(sig) = &target.sig {
                    let toks = ohmyso::jni::suggest_args_for_sig(sig);
                    let mut v: Vec<CliArg> =
                        toks.iter().filter_map(|t| parse_cli_arg(t).ok()).collect();
                    if !is_create {
                        if let Some(p) = created_ptr.filter(|p| *p != 0) {
                            // Every J (long) parameter in native-pointer
                            // APIs carries the native object pointer.
                            for (idx, ty) in ohmyso::jni::sig_param_types(sig).iter().enumerate() {
                                if ty == "J" {
                                    if let Some(slot) = v.get_mut(idx) {
                                        *slot = CliArg::UInt(p);
                                    }
                                }
                            }
                        }
                    }
                    v
                } else if !is_create {
                    match created_ptr.filter(|p| *p != 0) {
                        Some(p) => vec![CliArg::UInt(p)],
                        None => Vec::new(),
                    }
                } else {
                    Vec::new()
                };
                let arg_regs = match emu.materialize_args(&trial_args, true) {
                    Ok(r) => r,
                    Err(e) => {
                        println!("[session] {} arg setup failed: {e}", target.label);
                        crashed += 1;
                        continue;
                    }
                };
                match emu.call(target.addr, &arg_regs) {
                    Ok(outcome) => {
                        ok += 1;
                        let m_lower = target.method.to_ascii_lowercase();
                        let is_factory = is_create || m_lower.contains("find");
                        if is_factory && outcome.ret != 0 && outcome.stopped.is_none() {
                            if is_create {
                                created_ptr = Some(outcome.ret);
                            }
                            last_created = Some(outcome.ret);
                        }
                        let mut extra = String::new();
                        if let Some(s) = emu.jni_string(outcome.ret) {
                            extra = format!(" jstring={s:?}");
                        }
                        let stopped = outcome
                            .stopped
                            .as_ref()
                            .map(|r| format!(" stopped:{r}"))
                            .unwrap_or_default();
                        println!(
                            "[session] {} @ {:#x} -> {:#x}{} ({} insns){}",
                            target.label, target.addr, outcome.ret, extra, outcome.insns, stopped
                        );
                    }
                    Err(e) => {
                        crashed += 1;
                        println!(
                            "[session] {} @ {:#x} CRASH {}",
                            target.label,
                            target.addr,
                            crash_key(&e)
                        );
                    }
                }
            }
        }
        println!(
            "\n[session] summary: {ok} ok, {crashed} crashed/stopped-early of {trialled} trialled"
        );
        return Ok(());
    }
    println!(
        "\ntrialling {} target(s) with {} template arg(s), fresh emulator each:",
        targets.len().min(max_trials),
        cli_args.len()
    );
    let mut ok = 0usize;
    let mut crashed = 0usize;
    for target in targets.iter().take(max_trials) {
        let mut emu = match Emulator::new(info0.clone(), opts.clone()) {
            Ok(e) => e,
            Err(e) => {
                eprintln!("[solve] {} load failed: {e}", target.label);
                crashed += 1;
                continue;
            }
        };
        if !no_init {
            if let Err(e) = emu.run_init() {
                eprintln!("[solve] {} init failed ({e}); trying anyway", target.label);
            }
        }
        if info0.has_jni_onload() {
            if let Err(e) = emu.call_jni_onload() {
                eprintln!(
                    "[solve] {} JNI_OnLoad failed ({e}); trying anyway",
                    target.label
                );
            }
        }
        // No explicit template: fall back to the discovered native's
        // signature-derived arguments (empty string/bytearray instead of
        // garbage registers), so first trials are safe by construction.
        let trial_args: Vec<CliArg> = if cli_args.is_empty() {
            match &target.sig {
                Some(sig) => {
                    let toks = ohmyso::jni::suggest_args_for_sig(sig);
                    if !toks.is_empty() {
                        eprintln!(
                            "[solve] {}: using signature-derived args {}",
                            target.label,
                            toks.join(" ")
                        );
                    }
                    toks.iter().filter_map(|t| parse_cli_arg(t).ok()).collect()
                }
                None => Vec::new(),
            }
        } else {
            cli_args.clone()
        };
        let arg_regs = match emu.materialize_args(&trial_args, true) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[solve] {} arg setup failed: {e}", target.label);
                crashed += 1;
                continue;
            }
        };
        match emu.call(target.addr, &arg_regs) {
            Ok(outcome) => {
                ok += 1;
                let mut extra = String::new();
                if let Some(s) = emu.jni_string(outcome.ret) {
                    extra = format!(" jstring={s:?}");
                }
                let stopped = outcome
                    .stopped
                    .as_ref()
                    .map(|r| format!(" stopped:{r}"))
                    .unwrap_or_default();
                println!(
                    "[solve] {} @ {:#x} -> {:#x}{} ({} insns){}",
                    target.label, target.addr, outcome.ret, extra, outcome.insns, stopped
                );
            }
            Err(e) => {
                crashed += 1;
                println!(
                    "[solve] {} @ {:#x} CRASH {}",
                    target.label,
                    target.addr,
                    crash_key(&e)
                );
            }
        }
    }
    println!(
        "\n[solve] summary: {ok} ok, {crashed} crashed/stopped-early of {} trialled",
        ok + crashed
    );
    println!(
        "[solve] next: pick a target, then `ohmyso run {} --func <name> --jni --trace-jni --args ... --ret ...`",
        path.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------

fn main() -> Result<()> {
    // tracing subscriber (RUST_LOG env filter, default warn). Most solver
    // output goes straight to stderr so stdout stays machine-readable.
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();

    let cli = Cli::parse();
    match cli.command {
        Command::Info { path } => cmd_info(&path),
        Command::Doctor { path } => cmd_doctor(&path),
        Command::Run {
            path,
            func,
            offset,
            jni,
            args,
            ret,
            run_init,
            jni_onload,
            trace_jni,
            trace_libc,
            trace_asm,
            max_insns,
            mock,
            mock_json,
            diff_data,
            repeat,
            watch,
        } => cmd_run(
            &path, func, offset, jni, args, ret, run_init, jni_onload, trace_jni, trace_libc,
            trace_asm, max_insns, mock, mock_json, diff_data, repeat, watch,
        ),
        Command::Solve {
            path,
            args,
            no_init,
            no_try_exports,
            session,
            max_trials,
            trace_jni,
            trace_libc,
            trace_asm,
            max_insns,
            mock,
            mock_json,
            dex,
        } => {
            let dex_sigs = match &dex {
                Some(p) => {
                    let raw = std::fs::read(p)
                        .with_context(|| format!("cannot read dex {}", p.display()))?;
                    ohmyso::dex::parse_dex(&raw)
                        .map(|d| d.sig_map())
                        .map_err(|e| anyhow::anyhow!("{e}"))?
                }
                None => std::collections::HashMap::new(),
            };
            cmd_solve(
                &path,
                args,
                no_init,
                no_try_exports,
                session,
                max_trials,
                trace_jni,
                trace_libc,
                trace_asm,
                max_insns,
                mock,
                mock_json,
                dex_sigs,
            )
        }
        Command::Apk {
            path,
            extract,
            solve,
            session,
            batch_solve,
        } => cmd_apk(&path, extract, solve, session, batch_solve),
        Command::Fuzz {
            path,
            func,
            offset,
            jni,
            args,
            count,
            seed,
            run_init,
            jni_onload,
            trace_jni,
            trace_libc,
            trace_asm,
            max_insns,
            mock,
            mock_json,
        } => cmd_fuzz(
            &path, func, offset, jni, args, count, seed, run_init, jni_onload, trace_jni,
            trace_libc, trace_asm, max_insns, mock, mock_json,
        ),
        Command::Strings {
            path,
            min_len,
            keyword,
            limit,
        } => cmd_strings(&path, min_len, keyword, limit),
        Command::Symbols { path, pattern } => cmd_symbols(&path, pattern),
        Command::Dump {
            path,
            offset,
            len,
            run_init,
            func,
            call_addr,
        } => cmd_dump(&path, offset, len, run_init, func, call_addr),
        Command::Disasm {
            path,
            func,
            offset,
            count,
        } => cmd_disasm(&path, func, offset, count),
    }
}
