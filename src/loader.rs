//! ELF64/AArch64 parsing with `goblin` 0.10.
//!
//! This module is deliberately Unicorn-free: it only *describes* the file
//! (segments, symbols, relocations, `.init_array`) so `info`/`doctor` can
//! triage a `.so` without spinning up an emulator. Address translation to
//! the guest (`BINARY_BASE + vaddr - min_vaddr`) lives here too.

use std::collections::HashMap;

use crate::memory::{BINARY_BASE, PAGE_SIZE, align_down, align_up};

/// `EM_AARCH64`.
pub const EM_AARCH64: u16 = 183;
/// `PT_LOAD`.
pub const PT_LOAD: u32 = 1;
/// `SHT_INIT_ARRAY`.
pub const SHT_INIT_ARRAY: u32 = 14;

// AArch64 relocation types we resolve (see elf.h / goblin constants_relocation).
pub const R_AARCH64_COPY: u32 = 1024;
pub const R_AARCH64_GLOB_DAT: u32 = 1025;
pub const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub const R_AARCH64_RELATIVE: u32 = 1027;
pub const R_AARCH64_IRELATIVE: u32 = 1032;
pub const R_AARCH64_ABS64: u32 = 257;

/// Human-readable name for a relocation type we care about.
pub fn reloc_type_name(r_type: u32) -> String {
    match r_type {
        R_AARCH64_COPY => "COPY".into(),
        R_AARCH64_GLOB_DAT => "GLOB_DAT".into(),
        R_AARCH64_JUMP_SLOT => "JUMP_SLOT".into(),
        R_AARCH64_RELATIVE => "RELATIVE".into(),
        R_AARCH64_IRELATIVE => "IRELATIVE".into(),
        R_AARCH64_ABS64 => "ABS64".into(),
        0 => "NONE".into(),
        other => format!("TYPE_{other}"),
    }
}

/// Errors from ELF parsing.
#[derive(Debug, thiserror::Error)]
pub enum LoaderError {
    #[error("not an ELF file: {0}")]
    NotElf(String),
    #[error("wrong machine: e_machine={0} (expected {EM_AARCH64} = EM_AARCH64)")]
    WrongArch(u16),
    #[error("ELF parse error: {0}")]
    Parse(String),
}

/// Read one little-endian qword from raw file bytes at a raw ELF vaddr.
fn read_qword_at_vaddr(bytes: &[u8], segments: &[Segment], vaddr: u64) -> Option<u64> {
    for seg in segments {
        if vaddr >= seg.p_vaddr && vaddr + 8 <= seg.p_vaddr.saturating_add(seg.p_filesz) {
            let off = seg.p_offset as usize + (vaddr - seg.p_vaddr) as usize;
            if off + 8 <= bytes.len() {
                return Some(u64::from_le_bytes(bytes[off..off + 8].try_into().ok()?));
            }
        }
    }
    None
}

/// One `PT_LOAD` segment, copied out of goblin.
#[derive(Debug, Clone)]
pub struct Segment {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

impl Segment {
    /// `R`/`W`/`X` letters for display.
    pub fn flags_str(&self) -> String {
        let mut s = String::new();
        if self.p_flags & 4 != 0 {
            s.push('R');
        }
        if self.p_flags & 2 != 0 {
            s.push('W');
        }
        if self.p_flags & 1 != 0 {
            s.push('X');
        }
        if s.is_empty() {
            s.push('-');
        }
        s
    }
}

/// One `.rela.dyn` / `.rela.plt` entry, resolved to a symbol name up front.
#[derive(Debug, Clone)]
pub struct RelocInfo {
    /// Raw ELF vaddr of the location to patch.
    pub r_offset: u64,
    pub r_type: u32,
    /// Addend (RELA). `None` is treated as 0.
    pub addend: i64,
    pub sym_name: Option<String>,
    /// Raw symbol value (0 for undefined imports).
    pub sym_value: u64,
    pub sym_defined: bool,
}

/// Everything known about a `.so` before emulation starts.
#[derive(Debug, Clone)]
pub struct ElfInfo {
    pub bytes: Vec<u8>,
    pub entry: u64,
    pub is_64: bool,
    pub machine: u16,
    pub segments: Vec<Segment>,
    /// Smallest `PT_LOAD` vaddr page-aligned down (usually 0 for shared libs).
    pub min_vaddr: u64,
    /// `BINARY_BASE - min_vaddr`; guest = `load_bias.wrapping_add(raw)`.
    pub load_bias: u64,
    /// Exported (defined, global/weak) dynsyms: name -> raw vaddr.
    pub exports: HashMap<String, u64>,
    /// Undefined dynsym names (imports), in file order, de-duplicated.
    pub imports: Vec<String>,
    pub relocations: Vec<RelocInfo>,
    /// Raw vaddrs from `.init_array` sections (0 / -1 sentinels filtered).
    pub init_array: Vec<u64>,
    /// `DT_INIT` raw vaddr, if present (legacy single initializer).
    pub dt_init: Option<u64>,
    /// Section names in file order (for `info` display).
    pub section_names: Vec<String>,
    /// `DT_NEEDED` library names.
    pub needed: Vec<String>,
}

impl Default for ElfInfo {
    fn default() -> Self {
        Self {
            bytes: Vec::new(),
            entry: 0,
            is_64: true,
            machine: EM_AARCH64,
            segments: Vec::new(),
            min_vaddr: 0,
            load_bias: BINARY_BASE,
            exports: HashMap::new(),
            imports: Vec::new(),
            relocations: Vec::new(),
            init_array: Vec::new(),
            dt_init: None,
            section_names: Vec::new(),
            needed: Vec::new(),
        }
    }
}

impl ElfInfo {
    /// Parse a 64-bit AArch64 ELF shared object from raw bytes.
    pub fn parse(bytes: Vec<u8>) -> Result<Self, LoaderError> {
        let obj = goblin::Object::parse(&bytes).map_err(|e| LoaderError::Parse(e.to_string()))?;
        let elf = match obj {
            goblin::Object::Elf(e) => e,
            _other => {
                return Err(LoaderError::NotElf(
                    "expected ELF, got a non-ELF object".into(),
                ));
            }
        };
        if elf.header.e_machine != EM_AARCH64 {
            return Err(LoaderError::WrongArch(elf.header.e_machine));
        }

        let mut segments: Vec<Segment> = Vec::new();
        for ph in &elf.program_headers {
            if ph.p_type == PT_LOAD {
                segments.push(Segment {
                    p_type: ph.p_type,
                    p_flags: ph.p_flags,
                    p_offset: ph.p_offset,
                    p_vaddr: ph.p_vaddr,
                    p_filesz: ph.p_filesz,
                    p_memsz: ph.p_memsz,
                    p_align: ph.p_align,
                });
            }
        }
        let min_vaddr = segments
            .iter()
            .map(|s| align_down(s.p_vaddr, PAGE_SIZE))
            .min()
            .unwrap_or(0);
        let load_bias = BINARY_BASE.wrapping_sub(min_vaddr);

        // Dynamic symbols: exports + imports.
        let mut exports: HashMap<String, u64> = HashMap::new();
        let mut imports: Vec<String> = Vec::new();
        for sym in elf.dynsyms.iter() {
            let name = elf
                .dynstrtab
                .get_at(sym.st_name as usize)
                .unwrap_or("")
                .to_string();
            if name.is_empty() {
                continue;
            }
            let defined = sym.st_shndx != 0; // SHN_UNDEF == 0
            let bind = sym.st_info >> 4;
            if defined {
                if sym.st_value != 0 && (bind == 1 || bind == 2) {
                    exports.insert(name, sym.st_value);
                }
            } else if !imports.iter().any(|n| *n == name) {
                imports.push(name);
            }
        }

        // Relocations (.rela.dyn + .rela.plt).
        //
        // Primary path: read SHT_RELA sections straight from the file bytes
        // (24-byte entries: r_offset, r_info{sym,type}, r_addend). This is
        // version-proof against goblin dynrel quirks and covers both dynamic
        // and PLT relocation sections. Fallback: goblin's dynrels/pltrelocs.
        let sym_lookup = |r_sym: usize| -> (Option<String>, u64, bool) {
            if r_sym == 0 {
                return (None, 0, false);
            }
            match elf.dynsyms.get(r_sym) {
                Some(sym) => (
                    Some(
                        elf.dynstrtab
                            .get_at(sym.st_name as usize)
                            .unwrap_or("")
                            .to_string(),
                    ),
                    sym.st_value,
                    sym.st_shndx != 0,
                ),
                None => (None, 0, false),
            }
        };
        let mut relocations: Vec<RelocInfo> = Vec::new();
        const SHT_RELA: u32 = 4;
        for sh in &elf.section_headers {
            if sh.sh_type != SHT_RELA {
                continue;
            }
            let start = sh.sh_offset as usize;
            let end = start.saturating_add(sh.sh_size as usize).min(bytes.len());
            if start >= end {
                continue;
            }
            for chunk in bytes[start..end].chunks_exact(24) {
                let r_offset = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
                let r_info = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
                let r_addend = i64::from_le_bytes(chunk[16..24].try_into().unwrap());
                let r_sym = (r_info >> 32) as usize;
                let r_type = r_info as u32;
                let (sym_name, sym_value, sym_defined) = sym_lookup(r_sym);
                relocations.push(RelocInfo {
                    r_offset,
                    r_type,
                    addend: r_addend,
                    sym_name,
                    sym_value,
                    sym_defined,
                });
            }
        }
        if relocations.is_empty() {
            for rel in elf.dynrels.iter().chain(elf.pltrelocs.iter()) {
                let (sym_name, sym_value, sym_defined) = sym_lookup(rel.r_sym);
                relocations.push(RelocInfo {
                    r_offset: rel.r_offset,
                    r_type: rel.r_type,
                    addend: rel.r_addend.unwrap_or(0),
                    sym_name,
                    sym_value,
                    sym_defined,
                });
            }
        }

        // .init_array via section headers (shared objects normally retain
        // section headers even when stripped; values are raw vaddrs).
        let mut init_array: Vec<u64> = Vec::new();
        let mut section_names: Vec<String> = Vec::new();
        for sh in &elf.section_headers {
            let sname = elf
                .shdr_strtab
                .get_at(sh.sh_name as usize)
                .unwrap_or("")
                .to_string();
            section_names.push(sname);
            if sh.sh_type == SHT_INIT_ARRAY {
                let start = sh.sh_offset as usize;
                let end = start.saturating_add(sh.sh_size as usize).min(bytes.len());
                if start < end {
                    for chunk in bytes[start..end].chunks_exact(8) {
                        let v = u64::from_le_bytes(chunk.try_into().unwrap());
                        if v != 0 && v != u64::MAX {
                            init_array.push(v);
                        }
                    }
                }
            }
        }

        // Dynamic-section fallback: DT_INIT plus DT_INIT_ARRAY/ARRAYSZ.
        // Covers libraries whose section headers were stripped away.
        let mut dt_init: Option<u64> = None;
        if let Some(dyn_) = &elf.dynamic {
            let mut init_arr_addr: Option<u64> = None;
            let mut init_arr_sz: u64 = 0;
            for d in &dyn_.dyns {
                match d.d_tag {
                    12 => dt_init = Some(d.d_val),       // DT_INIT
                    25 => init_arr_addr = Some(d.d_val), // DT_INIT_ARRAY
                    27 => init_arr_sz = d.d_val,         // DT_INIT_ARRAYSZ
                    _ => {}
                }
            }
            if init_array.is_empty() {
                if let Some(base) = init_arr_addr {
                    let count = (init_arr_sz / 8).min(4096);
                    for i in 0..count {
                        if let Some(v) = read_qword_at_vaddr(&bytes, &segments, base + i * 8) {
                            if v != 0 && v != u64::MAX {
                                init_array.push(v);
                            }
                        }
                    }
                }
            }
        }

        // Copy borrowed-derived values out before moving `bytes` in.
        let entry = elf.header.e_entry;
        let is_64 =
            elf.header.e_ident[goblin::elf::header::EI_CLASS] == goblin::elf::header::ELFCLASS64;
        let machine = elf.header.e_machine;
        let needed: Vec<String> = elf.libraries.iter().map(|s| s.to_string()).collect();
        drop(elf);
        Ok(Self {
            bytes,
            entry,
            is_64,
            machine,
            segments,
            min_vaddr,
            load_bias,
            exports,
            imports,
            relocations,
            init_array,
            dt_init,
            section_names,
            needed,
        })
    }

    /// Read raw file bytes at a raw ELF vaddr (through PT_LOAD segments).
    /// Used by `disasm`/`dump` planning without emulation.
    pub fn read_at_vaddr(&self, raw: u64, len: usize) -> Option<Vec<u8>> {
        for seg in &self.segments {
            if raw >= seg.p_vaddr && raw < seg.p_vaddr.saturating_add(seg.p_filesz) {
                let off = seg.p_offset as usize + (raw - seg.p_vaddr) as usize;
                let avail = (seg.p_filesz as usize).saturating_sub((raw - seg.p_vaddr) as usize);
                let take = len.min(avail);
                let end = (off + take).min(self.bytes.len());
                if off < end {
                    return Some(self.bytes[off..end].to_vec());
                }
                return Some(Vec::new());
            }
        }
        None
    }

    /// Translate a raw ELF vaddr to a guest address.
    pub fn guest_addr(&self, raw: u64) -> u64 {
        self.load_bias.wrapping_add(raw)
    }

    /// Guest address of an exported symbol, if present.
    pub fn export_guest(&self, name: &str) -> Option<u64> {
        self.exports.get(name).map(|&raw| self.guest_addr(raw))
    }

    /// Exported `Java_*` symbol names, sorted (the classic JNI surface).
    pub fn java_exports(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .exports
            .keys()
            .filter(|n| n.starts_with("Java_"))
            .cloned()
            .collect();
        v.sort();
        v
    }

    /// Page-aligned size of the binary mapping region.
    pub fn binary_map_size(&self) -> u64 {
        let max_end = self
            .segments
            .iter()
            .map(|s| s.p_vaddr.saturating_add(s.p_memsz))
            .max()
            .unwrap_or(0);
        let span = max_end.saturating_sub(self.min_vaddr);
        align_up(span, PAGE_SIZE).max(0x10_0000)
    }

    /// Whether the library exports `JNI_OnLoad` (dynamic registration path).
    pub fn has_jni_onload(&self) -> bool {
        self.exports.contains_key("JNI_OnLoad")
    }

    /// Whether the library imports `RegisterNatives` (found via JNIEnv table
    /// at runtime instead — this checks the dynsym import list only).
    pub fn imports_register_natives_via_dynsym(&self) -> bool {
        self.imports.iter().any(|n| n == "RegisterNatives")
    }
}

/// One triage finding from classifying import names.
#[derive(Debug, Clone)]
pub struct ImportFlag {
    pub category: &'static str,
    pub symbol: String,
    pub note: &'static str,
}

/// Classify imports the way a solver would during triage: anti-debug first,
/// then the dynamic-registration trail, then file/time/log plumbing.
pub fn classify_imports(imports: &[String]) -> Vec<ImportFlag> {
    let mut out = Vec::new();
    for name in imports {
        let n: &str = name.as_str();
        let (cat, note): (&str, &str) = match n {
            "ptrace" | "prctl" | "sysctl" => {
                ("anti-debug", "ohmyso stub returns 0 (TracerPid stays 0)")
            }
            "process_vm_readv" | "pidfd_open" => {
                ("anti-debug", "stubbed to 0 by the default-import handler")
            }
            "fopen" | "open" | "openat" | "fread" | "__fopen_chk" => (
                "file-io",
                "/proc/self/maps|status|cmdline are fed clean dummy data",
            ),
            "dlopen" | "dlsym" | "android_dlopen_ext" | "__android_dlopen_ext" => (
                "dynamic-load",
                "mock dlopen/dlsym resolve exports of this .so",
            ),
            "mprotect" | "mmap" | "munmap" => (
                "memory-protect",
                "ohmyso maps everything RWX; mprotect/mmap stubs succeed",
            ),
            "__android_log_print" | "__android_log_write" | "__android_log_vprint" => {
                ("android-log", "printed straight to the terminal")
            }
            "clock_gettime" | "gettimeofday" | "time" | "clock" => {
                ("time", "wall clock is served, sleeping is a no-op")
            }
            "RegisterNatives" => ("jni-register", "rare as dynsym; normally via JNIEnv table"),
            "exit" | "_exit" | "abort" | "__stack_chk_fail" => (
                "process-exit",
                "stops emulation cleanly instead of killing ohmyso",
            ),
            "pthread_create" => ("threading", "pthread_create stubbed (thread is NOT run)"),
            "qsort" | "bsearch" => (
                "callback",
                "guest callbacks cannot re-enter Unicorn; stubbed with a warning",
            ),
            _ if n.contains("memcpy") || n.contains("memmove") || n.contains("memset") => (
                "string-decrypt?",
                "memcpy/memset are the classic decrypt-loop shape",
            ),
            _ if n.contains("ptrace") || n.contains("TracerPid") => {
                ("anti-debug", "name smells like an anti-debug check")
            }
            _ => continue,
        };
        out.push(ImportFlag {
            category: cat,
            symbol: name.clone(),
            note,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reloc_names() {
        assert_eq!(reloc_type_name(R_AARCH64_RELATIVE), "RELATIVE");
        assert_eq!(reloc_type_name(R_AARCH64_JUMP_SLOT), "JUMP_SLOT");
        assert_eq!(reloc_type_name(9999), "TYPE_9999");
    }

    #[test]
    fn classify_flags_antidebug() {
        let imports = vec![
            "memcpy".to_string(),
            "ptrace".to_string(),
            "RegisterNatives".to_string(),
            "printf".to_string(),
        ];
        let flags = classify_imports(&imports);
        assert!(flags.iter().any(|f| f.category == "anti-debug"));
        assert!(flags.iter().any(|f| f.category == "string-decrypt?"));
        assert!(flags.iter().any(|f| f.symbol == "RegisterNatives"));
    }

    #[test]
    fn default_info_guest_translation() {
        let info = ElfInfo::default();
        assert_eq!(info.guest_addr(0x1234), BINARY_BASE + 0x1234);
        assert!(info.binary_map_size() >= 0x10_0000);
    }
}
