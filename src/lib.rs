//! `ohmyso` library: Android ARM64 `.so` emulation + JNI solving.
//!
//! Modules:
//! - [`memory`] virtual address layout + deterministic guest heap
//! - [`loader`] goblin-based ELF64/AArch64 parsing & relocation planning
//! - [`emulator`] Unicorn engine, trap dispatch, AAPCS64 calling
//! - [`libc_hooks`] Bionic libc stubs + Linux syscall bridge
//! - [`jni`] fake `JavaVM`/`JNIEnv` and the JNI handle table

pub mod apk;
pub mod dex;
pub mod emulator;
pub mod fuzz;
pub mod jni;
pub mod libc_hooks;
pub mod loader;
pub mod memory;

/// Re-exported `bytes` buffer type used by the guest-memory helpers.
pub use bytes::Bytes;
pub use emulator::{ArgRegs, CliArg, Emulator, EmulatorOptions, RunOutcome};
pub use loader::ElfInfo;
pub use memory::{BINARY_BASE, HEAP_BASE, HOOK_BASE, STACK_BASE, STOP_ADDR};
