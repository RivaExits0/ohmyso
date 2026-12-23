//! Execution engine: Unicorn instance, HOOK_BASE trap dispatch, AAPCS64
//! call setup, tracing hooks and crash dumps.
//!
//! Design: all mutable emulation state lives in a `Shared` behind
//! `Rc<RefCell<_>>` so Unicorn hook closures (which receive `&mut Unicorn`)
//! can reach the heap allocator / JNI table / fd table through a clone.
//! Trap addresses in `HOOK_BASE` also contain a real `RET` instruction as a
//! belt-and-braces fallback: if a hook's PC rewrite were ever ignored, the
//! `RET` returns through `LR` with whatever `X0` the handler set.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Instant;

use unicorn_engine::unicorn_const::RegisterARM64;
use unicorn_engine::{Arch, HookType, Mode, Prot, Unicorn};

use crate::jni::{DiscoveredNative, JNI_FUNC_NAMES, JniTable, MockConfig};
use crate::loader::ElfInfo;
use crate::memory::{
    HOOK_BASE, HOOK_SIZE, HeapAllocator, PAGE_SIZE, STACK_TOP, STOP_ADDR, align_up,
};

/// ARM64 `RET` instruction (little-endian bytes), written at every trap.
pub const RET_INSN: [u8; 4] = [0xC0, 0x03, 0x5F, 0xD6];

/// Stack-canary value planted at `TPIDR_EL0 + 0x28` in every emulator.
pub const TLS_CANARY: u64 = 0x0F1E_2D3C_4B5A_6978;

/// Emulator knobs (CLI flags map onto this).
#[derive(Debug, Clone)]
pub struct EmulatorOptions {
    pub trace_jni: bool,
    pub trace_libc: bool,
    pub trace_asm: bool,
    pub max_insns: u64,
    pub mock: MockConfig,
    /// Watchpoint: log every guest write to this guest address (u64 slot).
    pub watch: Option<u64>,
}

impl Default for EmulatorOptions {
    fn default() -> Self {
        Self {
            trace_jni: false,
            trace_libc: false,
            trace_asm: false,
            max_insns: 10_000_000,
            mock: MockConfig::default(),
            watch: None,
        }
    }
}

/// What a trap address dispatches to.
#[derive(Debug, Clone)]
pub enum HookKind {
    Libc(String),
    Jni(String),
    JavaVm(String),
}

/// A fake open file behind a guest fd / `FILE*`.
#[derive(Debug, Clone)]
pub struct FakeFile {
    pub data: Vec<u8>,
    pub pos: usize,
    /// Files opened read-only reject writes (best effort).
    pub writable: bool,
}

impl FakeFile {
    pub fn new(data: Vec<u8>, writable: bool) -> Self {
        Self {
            data,
            pos: 0,
            writable,
        }
    }
}

/// Mutable emulation state shared with hook closures.
pub struct Shared {
    pub heap: HeapAllocator,
    pub hooks: HashMap<u64, HookKind>,
    pub hook_by_name: HashMap<String, u64>,
    /// Next dynamic trap slot (slots 0..256 = JNI, 256..272 = JavaVM,
    /// 512+ = libc/imports, stride 16 bytes).
    pub hook_next_slot: u64,
    pub jni: JniTable,
    pub jni_this: u64,
    pub jni_env_addr: u64,
    pub java_vm_addr: u64,
    pub trace_jni: bool,
    pub trace_libc: bool,
    pub trace_asm: bool,
    pub insns: u64,
    pub max_insns: u64,
    pub stop_requested: bool,
    pub stopped_reason: Option<String>,
    pub last_fault: Option<(u64, usize, String)>,
    pub rand_state: u64,
    pub fds: HashMap<i64, FakeFile>,
    pub next_fd: i64,
    pub discovered_natives: Vec<DiscoveredNative>,
    /// Intelligence log: FindClass/Get*ID/RegisterNatives/Call* lines.
    pub jni_calls_log: Vec<String>,
    pub mock: MockConfig,
    pub errno_addr: u64,
    pub undef_logged: HashSet<String>,
    pub started: Instant,
    pub exception_pending: bool,
    pub exports: HashMap<String, u64>,
    pub strtok_ptr: u64,
    pub brk_cur: u64,
    /// Lazily allocated fake `pthread_t` storage for `pthread_self`.
    pub pthread_self_addr: u64,
    /// Guest TLS block (TPIDR_EL0 points here; canary lives at +0x28).
    pub tls_base: u64,
    /// Memory watchpoint address, if configured (`--watch`).
    pub watch: Option<u64>,
}

impl Shared {
    pub fn new(opts: &EmulatorOptions, exports: HashMap<String, u64>) -> Self {
        Self {
            heap: HeapAllocator::new(),
            hooks: HashMap::new(),
            hook_by_name: HashMap::new(),
            hook_next_slot: 512,
            jni: JniTable::new(),
            jni_this: 0,
            jni_env_addr: 0,
            java_vm_addr: 0,
            trace_jni: opts.trace_jni,
            trace_libc: opts.trace_libc,
            trace_asm: opts.trace_asm,
            insns: 0,
            max_insns: opts.max_insns,
            stop_requested: false,
            stopped_reason: None,
            last_fault: None,
            rand_state: 0x2545_F491_4F6C_DD1D,
            fds: HashMap::new(),
            next_fd: 3,
            discovered_natives: Vec::new(),
            jni_calls_log: Vec::new(),
            mock: opts.mock.clone(),
            errno_addr: 0,
            undef_logged: HashSet::new(),
            started: Instant::now(),
            exception_pending: false,
            exports,
            strtok_ptr: 0,
            brk_cur: 0,
            pthread_self_addr: 0,
            tls_base: 0,
            watch: opts.watch,
        }
    }

    /// Next pseudo-random u32 (LCG) for rand/srand/arc4random/getrandom.
    pub fn next_rand(&mut self) -> u32 {
        self.rand_state = self
            .rand_state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.rand_state >> 33) as u32
    }
}

/// Errors returned by the emulator.
#[derive(Debug, thiserror::Error)]
pub enum EmuError {
    #[error("unicorn error: {0}")]
    Uc(String),
    #[error("emulation crashed\n{0}")]
    Crash(String),
    #[error("symbol not found: {0}")]
    NotFound(String),
    #[error("io error: {0}")]
    Io(String),
    #[error("guest memory error at {addr:#x}: {msg}")]
    Mem { addr: u64, msg: String },
}

fn uc_err(e: unicorn_engine::uc_error) -> EmuError {
    EmuError::Uc(format!("{e:?}"))
}

/// Result of one top-level guest call.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub ret: u64,
    /// `Some(reason)` when execution stopped early (exit(), limit, …).
    pub stopped: Option<String>,
    pub insns: u64,
}

/// A typed CLI argument, materialized into registers/heap by the emulator.
#[derive(Debug, Clone)]
pub enum CliArg {
    Int(i64),
    UInt(u64),
    Bool(bool),
    Null,
    Str(String),
    Bytes(Vec<u8>),
    File(PathBuf),
    Float(f32),
    Double(f64),
    Class(String),
    Object(String),
}

/// Concrete register payload for one call (AAPCS64).
#[derive(Debug, Clone, Default)]
pub struct ArgRegs {
    pub x: Vec<u64>,
    pub s_bits: Vec<u32>,
    pub d_bits: Vec<u64>,
}

// ---------------------------------------------------------------------------
// Guest-memory helpers shared with libc/jni dispatch (they receive the
// hook's `&mut Unicorn`, never the `Emulator`).

pub(crate) fn gm_read(uc: &Unicorn<'_, ()>, addr: u64, len: usize) -> Result<Vec<u8>, String> {
    uc.mem_read_as_vec(addr, len)
        .map_err(|e| format!("read {len} bytes at {addr:#x}: {e:?}"))
}

pub(crate) fn gm_write(uc: &mut Unicorn<'_, ()>, addr: u64, bytes: &[u8]) -> Result<(), String> {
    uc.mem_write(addr, bytes)
        .map_err(|e| format!("write {} bytes at {addr:#x}: {e:?}", bytes.len()))
}

/// Read a NUL-terminated string (best effort, capped at 64 KiB).
pub fn gm_read_cstr(uc: &Unicorn<'_, ()>, addr: u64) -> String {
    const CHUNK: usize = 512;
    const MAX: usize = 64 * 1024;
    let mut out: Vec<u8> = Vec::new();
    let mut off: u64 = 0;
    loop {
        if out.len() >= MAX {
            break;
        }
        match uc.mem_read_as_vec(addr + off, CHUNK) {
            Ok(mut chunk) => {
                if let Some(nul) = chunk.iter().position(|&b| b == 0) {
                    chunk.truncate(nul);
                    out.extend_from_slice(&chunk);
                    break;
                }
                out.extend_from_slice(&chunk);
                off += CHUNK as u64;
            }
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(crate) fn gm_read_u64(uc: &Unicorn<'_, ()>, addr: u64) -> u64 {
    let mut b = [0u8; 8];
    let _ = uc.mem_read(addr, &mut b);
    u64::from_le_bytes(b)
}

pub(crate) fn gm_write_u64(uc: &mut Unicorn<'_, ()>, addr: u64, v: u64) {
    let _ = uc.mem_write(addr, &v.to_le_bytes());
}

/// X-register by index (0..=30).
pub fn reg_x(i: usize) -> RegisterARM64 {
    match i {
        0 => RegisterARM64::X0,
        1 => RegisterARM64::X1,
        2 => RegisterARM64::X2,
        3 => RegisterARM64::X3,
        4 => RegisterARM64::X4,
        5 => RegisterARM64::X5,
        6 => RegisterARM64::X6,
        7 => RegisterARM64::X7,
        8 => RegisterARM64::X8,
        9 => RegisterARM64::X9,
        10 => RegisterARM64::X10,
        11 => RegisterARM64::X11,
        12 => RegisterARM64::X12,
        13 => RegisterARM64::X13,
        14 => RegisterARM64::X14,
        15 => RegisterARM64::X15,
        16 => RegisterARM64::X16,
        17 => RegisterARM64::X17,
        18 => RegisterARM64::X18,
        19 => RegisterARM64::X19,
        20 => RegisterARM64::X20,
        21 => RegisterARM64::X21,
        22 => RegisterARM64::X22,
        23 => RegisterARM64::X23,
        24 => RegisterARM64::X24,
        25 => RegisterARM64::X25,
        26 => RegisterARM64::X26,
        27 => RegisterARM64::X27,
        28 => RegisterARM64::X28,
        29 => RegisterARM64::X29,
        _ => RegisterARM64::X30,
    }
}

/// S-register (low 32 bits) by index.
pub fn reg_s(i: usize) -> RegisterARM64 {
    match i {
        0 => RegisterARM64::S0,
        1 => RegisterARM64::S1,
        2 => RegisterARM64::S2,
        3 => RegisterARM64::S3,
        4 => RegisterARM64::S4,
        5 => RegisterARM64::S5,
        6 => RegisterARM64::S6,
        7 => RegisterARM64::S7,
        _ => RegisterARM64::S0,
    }
}

/// D-register by index.
pub fn reg_d(i: usize) -> RegisterARM64 {
    match i {
        0 => RegisterARM64::D0,
        1 => RegisterARM64::D1,
        2 => RegisterARM64::D2,
        3 => RegisterARM64::D3,
        4 => RegisterARM64::D4,
        5 => RegisterARM64::D5,
        6 => RegisterARM64::D6,
        7 => RegisterARM64::D7,
        _ => RegisterARM64::D0,
    }
}

pub(crate) fn regs8(uc: &Unicorn<'_, ()>) -> [u64; 8] {
    let mut out = [0u64; 8];
    for i in 0..8 {
        out[i] = uc.reg_read(reg_x(i)).unwrap_or(0);
    }
    out
}

fn finish_trap(uc: &mut Unicorn<'_, ()>, ret: u64) {
    let lr = uc.reg_read(RegisterARM64::X30).unwrap_or(STOP_ADDR);
    let _ = uc.reg_write(RegisterARM64::X0, ret);
    let _ = uc.reg_write(RegisterARM64::PC, lr);
}

// ---------------------------------------------------------------------------

/// The emulator proper. One instance = one load of one `.so`.
pub struct Emulator {
    uc: Unicorn<'static, ()>,
    shared: Rc<RefCell<Shared>>,
    info: ElfInfo,
    jni_env: u64,
    java_vm: u64,
}

impl Emulator {
    /// Create Unicorn, map regions, load segments, lay out JNIEnv/JavaVM,
    /// apply relocations and register all hooks.
    pub fn new(info: ElfInfo, opts: EmulatorOptions) -> Result<Self, EmuError> {
        let mut uc: Unicorn<'static, ()> =
            Unicorn::new(Arch::ARM64, Mode::LITTLE_ENDIAN).map_err(uc_err)?;

        // Enable FP/SIMD at EL0 (CPACR_EL1.FPEN = 0b11) so NEON/FP code in
        // the guest does not fault. Best effort: Unicorn's default A72
        // model already permits it on most builds.
        {
            use unicorn_engine::unicorn_const::RegisterARM64CP;
            let cpacr = RegisterARM64CP::new()
                .op0(3)
                .op1(0)
                .crn(1)
                .crm(0)
                .op2(2)
                .val(0x0030_0000);
            let _ = uc.reg_write_arm64_coproc(&cpacr);
        }

        let bin_size = align_up(info.binary_map_size(), PAGE_SIZE);
        use crate::memory::{HEAP_BASE, HEAP_SIZE, HOOK_BASE as HB, STACK_BASE, STACK_SIZE};
        uc.mem_map(crate::memory::BINARY_BASE, bin_size, Prot::ALL)
            .map_err(uc_err)?;
        uc.mem_map(HEAP_BASE, HEAP_SIZE, Prot::ALL)
            .map_err(uc_err)?;
        uc.mem_map(STACK_BASE, STACK_SIZE, Prot::ALL)
            .map_err(uc_err)?;
        uc.mem_map(HB, HOOK_SIZE, Prot::ALL).map_err(uc_err)?;
        uc.mem_map(STOP_ADDR, PAGE_SIZE, Prot::ALL)
            .map_err(uc_err)?;
        let _ = HOOK_BASE;

        let guest_exports: HashMap<String, u64> = info
            .exports
            .iter()
            .map(|(n, &raw)| (n.clone(), info.guest_addr(raw)))
            .collect();
        let shared = Rc::new(RefCell::new(Shared::new(&opts, guest_exports)));

        let mut emu = Self {
            uc,
            shared,
            info,
            jni_env: 0,
            java_vm: 0,
        };
        emu.load_segments()?;
        emu.setup_jni_vm()?;
        // Guest TLS block: TPIDR_EL0 must point at writable memory or every
        // stack-canary-protected function (`mrs x19, tpidr_el0; ldr x8,
        // [x19,#0x28]`) faults on address 0x28. Canary at +0x28 (AAPCS64).
        {
            let tls = emu.alloc_guest_bytes(&vec![0u8; 0x1_0000], 64);
            if tls != 0 {
                let _ = emu.uc.mem_write(tls + 0x28, &TLS_CANARY.to_le_bytes());
                let _ = emu.uc.reg_write(RegisterARM64::TPIDR_EL0, tls);
                emu.shared.borrow_mut().tls_base = tls;
            }
        }
        emu.apply_relocations()?;
        emu.register_hooks()?;
        let _ = emu.uc.reg_write(RegisterARM64::SP, STACK_TOP - 16);
        Ok(emu)
    }

    /// Load raw machine code at `BINARY_BASE` (integration tests / snippets).
    pub fn from_raw_code(code: &[u8], opts: EmulatorOptions) -> Result<Self, EmuError> {
        let mut info = ElfInfo::default();
        info.bytes = code.to_vec();
        let mut emu = Self::new(info, opts)?;
        emu.uc
            .mem_write(crate::memory::BINARY_BASE, code)
            .map_err(uc_err)?;
        Ok(emu)
    }

    // -- setup -------------------------------------------------------------

    fn load_segments(&mut self) -> Result<(), EmuError> {
        let segments = self.info.segments.clone();
        for seg in &segments {
            let guest = self.info.guest_addr(seg.p_vaddr);
            let start = seg.p_offset as usize;
            let filesz = seg.p_filesz as usize;
            if filesz > 0 && start < self.info.bytes.len() {
                let end = (start + filesz).min(self.info.bytes.len());
                self.uc
                    .mem_write(guest, &self.info.bytes[start..end])
                    .map_err(uc_err)?;
            }
            if seg.p_memsz > seg.p_filesz {
                let zeros = vec![0u8; (seg.p_memsz - seg.p_filesz) as usize];
                let _ = self.uc.mem_write(guest + seg.p_filesz, &zeros);
            }
        }
        Ok(())
    }

    /// Allocate a trap slot, remember what it dispatches to, plant `RET`.
    fn register_trap(&mut self, slot: u64, kind: HookKind) -> u64 {
        let addr = HOOK_BASE + slot * 16;
        self.shared.borrow_mut().hooks.insert(addr, kind);
        let _ = self.uc.mem_write(addr, &RET_INSN);
        addr
    }

    /// Trap for an external import name (de-duplicated by name).
    fn dynamic_trap(&mut self, name: &str) -> u64 {
        if let Some(&addr) = self.shared.borrow().hook_by_name.get(name) {
            return addr;
        }
        let slot = {
            let mut sh = self.shared.borrow_mut();
            let s = sh.hook_next_slot;
            sh.hook_next_slot += 1;
            s
        };
        let addr = self.register_trap(slot, HookKind::Libc(name.to_string()));
        self.shared
            .borrow_mut()
            .hook_by_name
            .insert(name.to_string(), addr);
        addr
    }

    fn setup_jni_vm(&mut self) -> Result<(), EmuError> {
        // JNIEnv function table: one trap per JNINativeInterface slot.
        let mut iface: Vec<u64> = Vec::with_capacity(JNI_FUNC_NAMES.len());
        for (idx, fname) in JNI_FUNC_NAMES.iter().enumerate() {
            let addr = self.register_trap(idx as u64, HookKind::Jni((*fname).to_string()));
            iface.push(addr);
        }
        let iface_guest = self.alloc_guest_qwords(&iface);

        // JNIEnv struct: a single pointer to the interface table.
        let env_guest = self.alloc_guest_qwords(&[iface_guest]);

        // JavaVM invoke interface: 3 reserved + GetEnv/Attach/Detach.
        let vm_names = ["GetEnv", "AttachCurrentThread", "DetachCurrentThread"];
        let mut vm_iface: Vec<u64> = vec![0, 0, 0];
        for (i, n) in vm_names.iter().enumerate() {
            let addr = self.register_trap(256 + i as u64, HookKind::JavaVm((*n).to_string()));
            vm_iface.push(addr);
        }
        let vm_iface_guest = self.alloc_guest_qwords(&vm_iface);
        let vm_guest = self.alloc_guest_qwords(&[vm_iface_guest]);

        // errno cell + dummy `this` object.
        let errno_guest = self.alloc_guest_bytes(&[0u8; 8], 8);
        {
            let mut sh = self.shared.borrow_mut();
            sh.jni_env_addr = env_guest;
            sh.java_vm_addr = vm_guest;
            sh.errno_addr = errno_guest;
            let this = sh
                .jni
                .insert(crate::jni::JniValue::Object("ohmyso/Dummy".into()));
            sh.jni_this = this;
        }
        self.jni_env = env_guest;
        self.java_vm = vm_guest;
        Ok(())
    }

    fn apply_relocations(&mut self) -> Result<(), EmuError> {
        use crate::loader::*;
        let relocs = self.info.relocations.clone();
        for rel in &relocs {
            let target = self.info.guest_addr(rel.r_offset);
            let value: u64 = match rel.r_type {
                R_AARCH64_RELATIVE => self.info.guest_addr(rel.addend as u64),
                R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT | R_AARCH64_ABS64 => {
                    if rel.sym_defined {
                        self.info
                            .guest_addr(rel.sym_value)
                            .wrapping_add(rel.addend as u64)
                    } else if let Some(name) = &rel.sym_name {
                        if name.is_empty() {
                            0
                        } else {
                            self.dynamic_trap(name)
                        }
                    } else {
                        0
                    }
                }
                R_AARCH64_IRELATIVE => {
                    // IFUNC resolver: we cannot call it yet (no emu yet).
                    // Point the GOT at the resolver itself as an approximation
                    // and warn; Android/Bionic rarely ships IFUNCs here.
                    tracing::warn!(
                        "IRELATIVE at {target:#x}: resolver not pre-called, using resolver addr"
                    );
                    self.info.guest_addr(rel.addend as u64)
                }
                R_AARCH64_COPY => continue,
                1028 | 1029 | 1030 => 0, // TLS relocations: single-threaded mock
                other => {
                    tracing::warn!(
                        "unknown AArch64 relocation {} at {target:#x}, skipping",
                        reloc_type_name(other)
                    );
                    continue;
                }
            };
            if let Err(e) = self.uc.mem_write(target, &value.to_le_bytes()) {
                tracing::warn!("relocation write at {target:#x} failed: {e:?}");
            }
        }
        Ok(())
    }

    fn register_hooks(&mut self) -> Result<(), EmuError> {
        // 1) Trap dispatch on HOOK_BASE.
        {
            let shared = Rc::clone(&self.shared);
            self.uc
                .add_code_hook(
                    HOOK_BASE,
                    HOOK_BASE + HOOK_SIZE - 1,
                    move |uc, addr, _size| {
                        let kind = { shared.borrow().hooks.get(&addr).cloned() };
                        let Some(kind) = kind else { return };
                        let jni_env = shared.borrow().jni_env_addr;
                        let java_vm = shared.borrow().java_vm_addr;
                        let mut sh = shared.borrow_mut();
                        let ret = match &kind {
                            HookKind::Libc(name) => {
                                crate::libc_hooks::dispatch_libc(uc, &mut sh, name)
                            }
                            HookKind::Jni(name) => crate::jni::dispatch_jni(uc, &mut sh, name),
                            HookKind::JavaVm(name) => {
                                dispatch_java_vm(uc, &mut sh, name, jni_env, java_vm)
                            }
                        };
                        finish_trap(uc, ret);
                    },
                )
                .map_err(uc_err)?;
        }
        // 2) Global code hook: instruction budget + optional asm trace.
        {
            let shared = Rc::clone(&self.shared);
            self.uc
                .add_code_hook(0, 0x0000_FFFF_FFFF_FFFF, move |uc, addr, _size| {
                    let mut sh = shared.borrow_mut();
                    sh.insns += 1;
                    if sh.insns > sh.max_insns && !sh.stop_requested {
                        sh.stop_requested = true;
                        sh.stopped_reason =
                            Some(format!("instruction limit {} exceeded", sh.max_insns));
                        let _ = uc.emu_stop();
                        // Belt and braces for self-loop blocks that may not
                        // revisit a block boundary promptly.
                        let _ = uc.reg_write(RegisterARM64::PC, STOP_ADDR);
                    }
                    if sh.trace_asm {
                        let mut insn = [0u8; 4];
                        let _ = uc.mem_read(addr, &mut insn);
                        let x0 = uc.reg_read(RegisterARM64::X0).unwrap_or(0);
                        let x1 = uc.reg_read(RegisterARM64::X1).unwrap_or(0);
                        let x8 = uc.reg_read(RegisterARM64::X8).unwrap_or(0);
                        let sp = uc.reg_read(RegisterARM64::SP).unwrap_or(0);
                        let lr = uc.reg_read(RegisterARM64::X30).unwrap_or(0);
                        eprintln!(
                            "[asm] {addr:#014x}: {:02x}{:02x}{:02x}{:02x}  x0={x0:#x} x1={x1:#x} x8={x8:#x} sp={sp:#x} lr={lr:#x}",
                            insn[3], insn[2], insn[1], insn[0]
                        );
                    }
                })
                .map_err(uc_err)?;
        }
        // 3) Memory faults: remember where, then fail the emu_start so the
        //    caller gets a crash dump instead of a hang.
        {
            let shared = Rc::clone(&self.shared);
            self.uc
                .add_mem_hook(
                    HookType::MEM_UNMAPPED | HookType::MEM_PROT,
                    0,
                    0x0000_FFFF_FFFF_FFFF,
                    move |_uc, memtype, addr, size, _value| {
                        shared.borrow_mut().last_fault = Some((addr, size, format!("{memtype:?}")));
                        false
                    },
                )
                .map_err(uc_err)?;
        }
        // 3b) Optional memory watchpoint (guest writes to one qword slot).
        if let Some(watch_addr) = self.shared.borrow().watch {
            self.uc
                .add_mem_hook(
                    HookType::MEM_WRITE,
                    watch_addr,
                    watch_addr + 7,
                    move |uc, _memtype, addr, _size, value| {
                        let pc = uc.reg_read(RegisterARM64::PC).unwrap_or(0);
                        eprintln!(
                            "[watch] write {value:#x} -> {addr:#x} from pc={pc:#x}"
                        );
                        true
                    },
                )
                .map_err(uc_err)?;
        }
        // 4) SVC #0 -> Linux AArch64 syscall bridge.
        {
            let shared = Rc::clone(&self.shared);
            self.uc
                .add_intr_hook(move |uc, _intno| {
                    let nr = uc.reg_read(RegisterARM64::X8).unwrap_or(0);
                    let mut args = [0u64; 6];
                    for (i, slot) in args.iter_mut().enumerate() {
                        *slot = uc.reg_read(reg_x(i)).unwrap_or(0);
                    }
                    let mut sh = shared.borrow_mut();
                    let ret = crate::libc_hooks::handle_syscall(uc, &mut sh, nr, &args);
                    let _ = uc.reg_write(RegisterARM64::X0, ret as u64);
                })
                .map_err(uc_err)?;
        }
        Ok(())
    }

    // -- guest allocation helpers -------------------------------------------

    /// Allocate guest memory and write `data` (at least 16 bytes).
    pub fn alloc_guest_bytes(&mut self, data: &[u8], align: usize) -> u64 {
        let size = data.len().max(16);
        let ptr = self.shared.borrow_mut().heap.alloc(size, align.max(8));
        if ptr != 0 {
            if data.is_empty() {
                let _ = self.uc.mem_write(ptr, &vec![0u8; size]);
            } else {
                let _ = self.uc.mem_write(ptr, data);
            }
        }
        ptr
    }

    fn alloc_guest_qwords(&mut self, words: &[u64]) -> u64 {
        let mut bytes = Vec::with_capacity(words.len() * 8);
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        self.alloc_guest_bytes(&bytes, 8)
    }

    // -- calling -------------------------------------------------------------

    /// Materialize typed CLI args into a register payload.
    /// With `jni: true`, `[JNIEnv*, this]` are prepended (Java_* convention).
    pub fn materialize_args(&mut self, args: &[CliArg], jni: bool) -> Result<ArgRegs, EmuError> {
        let mut out = ArgRegs::default();
        if jni {
            out.x.push(self.jni_env);
            out.x.push(self.shared.borrow().jni_this);
        }
        for arg in args {
            match arg {
                CliArg::Int(v) => out.x.push(*v as u64),
                CliArg::UInt(v) => out.x.push(*v),
                CliArg::Bool(b) => out.x.push(u64::from(*b)),
                CliArg::Null => out.x.push(0),
                CliArg::Float(f) => out.s_bits.push(f.to_bits()),
                CliArg::Double(d) => out.d_bits.push(d.to_bits()),
                CliArg::Str(s) => {
                    if jni {
                        let h = self.shared.borrow_mut().jni.new_string(s.clone());
                        out.x.push(h);
                    } else {
                        let mut data = s.as_bytes().to_vec();
                        data.push(0);
                        out.x.push(self.alloc_guest_bytes(&data, 8));
                    }
                }
                CliArg::Bytes(b) => out.x.push(self.materialize_bytes(b, jni)),
                CliArg::File(path) => {
                    let data = std::fs::read(path)
                        .map_err(|e| EmuError::Io(format!("{}: {e}", path.display())))?;
                    out.x.push(self.materialize_bytes(&data, jni));
                }
                CliArg::Class(name) => {
                    if jni {
                        let h = self.shared.borrow_mut().jni.class_handle(name);
                        out.x.push(h);
                    } else {
                        let mut data = name.as_bytes().to_vec();
                        data.push(0);
                        out.x.push(self.alloc_guest_bytes(&data, 8));
                    }
                }
                CliArg::Object(class) => {
                    if jni {
                        let h = self
                            .shared
                            .borrow_mut()
                            .jni
                            .insert(crate::jni::JniValue::Object(class.clone()));
                        out.x.push(h);
                    } else {
                        out.x.push(self.alloc_guest_bytes(&[0u8; 8], 8));
                    }
                }
            }
        }
        Ok(out)
    }

    fn materialize_bytes(&mut self, data: &[u8], jni: bool) -> u64 {
        if jni {
            let h = self
                .shared
                .borrow_mut()
                .jni
                .insert(crate::jni::JniValue::Array {
                    elem_size: 1,
                    data: data.to_vec(),
                });
            h
        } else {
            self.alloc_guest_bytes(data, 8)
        }
    }

    /// Call a guest function with a prepared register payload (AAPCS64).
    pub fn call(&mut self, addr: u64, args: &ArgRegs) -> Result<RunOutcome, EmuError> {
        {
            let mut sh = self.shared.borrow_mut();
            sh.insns = 0;
            sh.stop_requested = false;
            sh.stopped_reason = None;
            sh.last_fault = None;
        }
        // Zero X0..X30, then load arguments.
        for i in 0..31 {
            let _ = self.uc.reg_write(reg_x(i), 0);
        }
        let stack_args: Vec<u64> = if args.x.len() > 8 {
            args.x[8..].to_vec()
        } else {
            Vec::new()
        };
        let stack_bytes = align_up(stack_args.len() as u64 * 8, 16);
        let sp = STACK_TOP - 16 - stack_bytes;
        if !stack_args.is_empty() {
            let mut bytes = Vec::with_capacity(stack_args.len() * 8);
            for v in &stack_args {
                bytes.extend_from_slice(&v.to_le_bytes());
            }
            self.uc.mem_write(sp, &bytes).map_err(uc_err)?;
        }
        let _ = self.uc.reg_write(RegisterARM64::SP, sp);
        let _ = self.uc.reg_write(RegisterARM64::X29, sp);
        let _ = self.uc.reg_write(RegisterARM64::X30, STOP_ADDR);
        let _ = self.uc.reg_write(RegisterARM64::PC, addr);
        for (i, v) in args.x.iter().take(8).enumerate() {
            let _ = self.uc.reg_write(reg_x(i), *v);
        }
        for (i, bits) in args.s_bits.iter().enumerate() {
            let _ = self.uc.reg_write(reg_s(i), *bits as u64);
        }
        for (i, bits) in args.d_bits.iter().enumerate() {
            let _ = self.uc.reg_write(reg_d(i), *bits);
        }

        // The code hook enforces the budget first (and records the reason);
        // emu_start's count is only a backstop with slack so the hook wins.
        let max_count = {
            let sh = self.shared.borrow();
            sh.max_insns.saturating_add(4096).min(usize::MAX as u64) as usize
        };
        match self.uc.emu_start(addr, STOP_ADDR, 0, max_count) {
            Ok(()) => {
                let ret = self.uc.reg_read(RegisterARM64::X0).unwrap_or(0);
                let (stopped, insns) = {
                    let sh = self.shared.borrow();
                    (
                        if sh.stop_requested {
                            Some(
                                sh.stopped_reason
                                    .clone()
                                    .unwrap_or_else(|| "stopped".into()),
                            )
                        } else {
                            None
                        },
                        sh.insns,
                    )
                };
                if let Some(reason) = &stopped {
                    eprintln!("[emu] stopped: {reason}");
                }
                Ok(RunOutcome {
                    ret,
                    stopped,
                    insns,
                })
            }
            Err(e) => {
                let dump = self.crash_dump(Some(format!("unicorn error: {e:?}")));
                Err(EmuError::Crash(dump))
            }
        }
    }

    /// Convenience: call with plain integer/pointer register arguments.
    pub fn call_function(&mut self, addr: u64, xargs: &[u64]) -> Result<RunOutcome, EmuError> {
        self.call(
            addr,
            &ArgRegs {
                x: xargs.to_vec(),
                ..Default::default()
            },
        )
    }

    /// Run every `.init_array` constructor (string-decrypt / anti-debug setup
    /// usually lives here). Each entry gets a fresh LR=STOP call.
    pub fn run_init(&mut self) -> Result<(), EmuError> {
        // DT_INIT first (legacy), then .init_array; de-duplicated so a
        // library listed in both places is only called once.
        let mut addrs: Vec<u64> = Vec::new();
        let mut seen: HashSet<u64> = HashSet::new();
        if let Some(raw) = self.info.dt_init {
            let g = self.info.guest_addr(raw);
            if seen.insert(g) {
                addrs.push(g);
            }
        }
        for &raw in &self.info.init_array {
            let g = self.info.guest_addr(raw);
            if seen.insert(g) {
                addrs.push(g);
            }
        }
        for addr in addrs {
            eprintln!("[init] calling constructor at {addr:#x}");
            match self.call_function(addr, &[]) {
                Ok(out) => {
                    if let Some(reason) = out.stopped {
                        eprintln!("[init] constructor at {addr:#x} stopped: {reason}");
                    }
                }
                Err(e) => {
                    let first = e.to_string().lines().next().unwrap_or("crash").to_string();
                    eprintln!("[init] constructor at {addr:#x} CRASH (skipping): {first}");
                }
            }
        }
        Ok(())
    }

    /// Call `JNI_OnLoad(JavaVM*, reserved=NULL)` and harvest natives.
    pub fn call_jni_onload(&mut self) -> Result<RunOutcome, EmuError> {
        let addr = self
            .info
            .export_guest("JNI_OnLoad")
            .ok_or_else(|| EmuError::NotFound("JNI_OnLoad".into()))?;
        self.call(
            addr,
            &ArgRegs {
                x: vec![self.java_vm, 0],
                ..Default::default()
            },
        )
    }

    // -- inspection ------------------------------------------------------------

    /// Resolve a symbol name: exports first, then RegisterNatives harvest.
    pub fn resolve(&self, name: &str) -> Option<u64> {
        if let Some(a) = self.info.export_guest(name) {
            return Some(a);
        }
        let sh = self.shared.borrow();
        sh.discovered_natives
            .iter()
            .find(|n| n.name == name)
            .map(|n| n.addr)
    }

    /// Interpret a user offset: values inside the binary mapping are taken as
    /// raw ELF vaddrs, values that already look like guest addresses pass
    /// through untouched.
    pub fn guest_offset(&self, raw: u64) -> u64 {
        if raw >= crate::memory::BINARY_BASE && raw < STOP_ADDR {
            raw
        } else {
            self.info.guest_addr(raw)
        }
    }

    pub fn info(&self) -> &ElfInfo {
        &self.info
    }

    pub fn jni_env_addr(&self) -> u64 {
        self.jni_env
    }

    pub fn java_vm_addr(&self) -> u64 {
        self.java_vm
    }

    pub fn discovered_natives(&self) -> Vec<DiscoveredNative> {
        self.shared.borrow().discovered_natives.clone()
    }

    pub fn jni_calls_log(&self) -> Vec<String> {
        self.shared.borrow().jni_calls_log.clone()
    }

    pub fn jni_string(&self, handle: u64) -> Option<String> {
        match self.shared.borrow().jni.get(handle) {
            Some(crate::jni::JniValue::String(s)) => Some(s.clone()),
            _ => None,
        }
    }

    pub fn jni_bytes(&self, handle: u64) -> Option<Vec<u8>> {
        match self.shared.borrow().jni.get(handle) {
            Some(crate::jni::JniValue::Array { data, .. }) => Some(data.clone()),
            _ => None,
        }
    }

    pub fn read_mem(&self, addr: u64, len: usize) -> Result<Vec<u8>, EmuError> {
        gm_read(&self.uc, addr, len).map_err(|msg| EmuError::Mem { addr, msg })
    }

    pub fn read_cstr(&self, addr: u64) -> String {
        gm_read_cstr(&self.uc, addr)
    }

    /// Snapshot all writable PT_LOAD ranges (guest addr + bytes), for
    /// `--diff-data` experiments (decrypt-in-place detection).
    pub fn snapshot_writable(&self) -> Vec<(u64, Vec<u8>)> {
        let mut ranges = Vec::new();
        for seg in &self.info.segments {
            if seg.p_flags & 2 != 0 && seg.p_memsz > 0 {
                let g = self.info.guest_addr(seg.p_vaddr);
                if let Ok(bytes) = self.read_mem(g, seg.p_memsz as usize) {
                    ranges.push((g, bytes));
                }
            }
        }
        ranges
    }

    /// Diff current writable memory against a [`Self::snapshot_writable`]
    /// snapshot. Returns coalesced changed runs `(addr, old, new)`.
    pub fn diff_snapshot(&self, before: &[(u64, Vec<u8>)]) -> Vec<(u64, Vec<u8>, Vec<u8>)> {
        let mut out = Vec::new();
        for (base, old) in before {
            let Ok(new) = self.read_mem(*base, old.len()) else {
                continue;
            };
            let mut i = 0usize;
            while i < old.len() {
                if old[i] != new[i] {
                    let start = i;
                    while i < old.len() && old[i] != new[i] {
                        i += 1;
                    }
                    out.push((
                        base + start as u64,
                        old[start..i].to_vec(),
                        new[start..i].to_vec(),
                    ));
                } else {
                    i += 1;
                }
            }
        }
        out
    }

    /// Full register/fault dump for a crash (PC/LR/SP/X0..X30 + fault addr).
    pub fn crash_dump(&self, note: Option<String>) -> String {
        let mut s = String::new();
        if let Some(n) = note {
            s.push_str(&format!("{n}\n"));
        }
        let pc = self.uc.reg_read(RegisterARM64::PC).unwrap_or(0);
        let sp = self.uc.reg_read(RegisterARM64::SP).unwrap_or(0);
        let lr = self.uc.reg_read(RegisterARM64::X30).unwrap_or(0);
        s.push_str(&format!("PC={pc:#x} LR={lr:#x} SP={sp:#x}\n"));
        for i in 0..31 {
            let v = self.uc.reg_read(reg_x(i)).unwrap_or(0);
            s.push_str(&format!("  X{i:<2} = {v:#018x} ({v})\n"));
        }
        // Best-effort x29 frame-chain backtrace (saved fp/lr pairs).
        s.push_str("backtrace:\n");
        {
            let mut frame_lr = lr;
            let mut frame_fp = self.uc.reg_read(RegisterARM64::X29).unwrap_or(0);
            for depth in 0..16u32 {
                if depth == 0 {
                    s.push_str(&format!("  #0 {frame_lr:#x} (pc={pc:#x})\n"));
                } else {
                    s.push_str(&format!("  #{depth} {frame_lr:#x} (fp={frame_fp:#x})\n"));
                }
                if frame_fp == 0 {
                    break;
                }
                let saved_fp = gm_read_u64(&self.uc, frame_fp);
                let saved_lr = gm_read_u64(&self.uc, frame_fp + 8);
                if saved_fp <= frame_fp || saved_lr == 0 {
                    break;
                }
                frame_fp = saved_fp;
                frame_lr = saved_lr;
            }
        }
        let sh = self.shared.borrow();
        if let Some((addr, size, what)) = &sh.last_fault {
            s.push_str(&format!("fault: {what} at {addr:#x} size={size}\n"));
        }
        s.push_str(&format!("instructions executed: {}\n", sh.insns));
        s
    }
}

/// JavaVM invoke-interface dispatch (GetEnv / Attach / Detach).
fn dispatch_java_vm(
    uc: &mut Unicorn<'_, ()>,
    sh: &mut Shared,
    name: &str,
    jni_env: u64,
    _java_vm: u64,
) -> u64 {
    let a = regs8(uc);
    match name {
        "GetEnv" | "AttachCurrentThread" => {
            // (vm, void**penv, ...) -> write our JNIEnv* through a[1].
            if a[1] != 0 {
                gm_write(uc, a[1], &jni_env.to_le_bytes()).ok();
            }
            if sh.trace_jni {
                eprintln!("[jni] JavaVM::{name} -> env={jni_env:#x}");
            }
            0 // JNI_OK
        }
        "DetachCurrentThread" => 0,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_helpers_cover_range() {
        for i in 0..31 {
            let _ = reg_x(i);
        }
        assert_eq!(reg_x(30), RegisterARM64::X30);
        assert_eq!(reg_s(3), RegisterARM64::S3);
        assert_eq!(reg_d(7), RegisterARM64::D7);
        assert_eq!(reg_s(99), RegisterARM64::S0);
    }

    #[test]
    fn ret_insn_encoding() {
        assert_eq!(u32::from_le_bytes(RET_INSN), 0xD65F_03C0);
    }
}
