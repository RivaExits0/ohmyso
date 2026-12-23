//! Integration tests: synthetic ARM64 scenarios against a real (fixture)
//! AArch64 `.so` plus hand-assembled raw snippets.
//!
//! The fixture (`tests/fixtures/libtest.so`, source `testlib.c`) exercises
//! JUMP_SLOT->libc traps (malloc/strcpy/strlen/free), RELATIVE relocations,
//! `.init_array`, JNI string/byte-array roundtrips and RegisterNatives.

use ohmyso::emulator::{CliArg, Emulator, EmulatorOptions};
use ohmyso::loader::ElfInfo;
use ohmyso::memory::BINARY_BASE;

fn load_fixture() -> Emulator {
    let bytes = include_bytes!("fixtures/libtest.so").to_vec();
    let info = ElfInfo::parse(bytes).expect("fixture must parse as AArch64 ELF");
    Emulator::new(info, EmulatorOptions::default()).expect("fixture must load")
}

fn sym(emu: &Emulator, name: &str) -> u64 {
    emu.resolve(name)
        .unwrap_or_else(|| panic!("symbol {name} not found"))
}

#[test]
fn pure_integer_math() {
    let mut emu = load_fixture();
    let addr = sym(&emu, "add_ints");
    let out = emu.call_function(addr, &[40, 2]).unwrap();
    assert_eq!(out.ret as i32, 42);
    let out = emu.call_function(addr, &[u32::MAX as u64, 1]).unwrap();
    assert_eq!(out.ret as u32, 0, "wraps like a guest int add");
}

#[test]
fn raw_code_add_and_return() {
    // add x0, x0, x1 ; ret
    let code: [u8; 8] = [0x00, 0x00, 0x01, 0x8B, 0xC0, 0x03, 0x5F, 0xD6];
    let mut emu = Emulator::from_raw_code(&code, EmulatorOptions::default()).unwrap();
    let out = emu.call_function(BINARY_BASE, &[30, 12]).unwrap();
    assert_eq!(out.ret, 42);
}

#[test]
fn xor_decrypt_loop_in_so() {
    let mut emu = load_fixture();
    let addr = sym(&emu, "xor_buf");
    // "hello" XOR 0x20 -> "HELLO"
    let ptr = emu.alloc_guest_bytes(b"hello", 8);
    // xor_buf returns void: X0 after return is meaningless per AAPCS, so we
    // only assert on the mutated buffer below.
    let _ = emu.call_function(addr, &[ptr, 5, 0x20]).unwrap();
    let data = emu.read_mem(ptr, 5).unwrap();
    assert_eq!(&data, b"HELLO");
    // XOR again restores the plaintext (symmetric decrypt loop).
    let _ = emu.call_function(addr, &[ptr, 5, 0x20]).unwrap();
    assert_eq!(&emu.read_mem(ptr, 5).unwrap(), b"hello");
}

#[test]
fn malloc_strcpy_strlen_roundtrip_through_libc_traps() {
    let mut emu = load_fixture();
    let addr = sym(&emu, "malloc_copy_len");
    let args = emu
        .materialize_args(&[CliArg::Str("ohmyso".into())], false)
        .unwrap();
    let out = emu.call(addr, &args).unwrap();
    assert_eq!(
        out.ret as i32, 6,
        "malloc+strcpy+strlen+free via HOOK_BASE traps"
    );
}

#[test]
fn init_array_runs_only_when_asked() {
    let mut emu = load_fixture();
    let addr = sym(&emu, "get_init_flag");
    let out = emu.call_function(addr, &[]).unwrap();
    assert_eq!(out.ret as i32, 0, "constructor has not run yet");

    let mut emu = load_fixture();
    assert_eq!(emu.info().init_array.len(), 1);
    emu.run_init().unwrap();
    let out = emu.call_function(addr, &[]).unwrap();
    assert_eq!(out.ret as i32, 0x1234);
}

#[test]
fn jni_new_string_utf_roundtrip() {
    let mut emu = load_fixture();
    let make = sym(&emu, "jni_make_string");
    let args = emu.materialize_args(&[], true).unwrap();
    let out = emu.call(make, &args).unwrap();
    assert_eq!(
        emu.jni_string(out.ret).as_deref(),
        Some("hello-ohmyso"),
        "guest NewStringUTF handle must decode in the JNI table"
    );
}

#[test]
fn jni_get_string_utf_chars_roundtrip() {
    let mut emu = load_fixture();
    // Materialize a jstring argument (env, this, handle).
    let args = emu
        .materialize_args(&[CliArg::Str("secret".into())], true)
        .unwrap();
    let read = sym(&emu, "jni_read_string");
    let out = emu.call(read, &args).unwrap();
    assert_ne!(out.ret, 0, "GetStringUTFChars must return a guest pointer");
    assert_eq!(emu.read_cstr(out.ret), "secret");

    // And its length through GetStringUTFLength.
    let len_fn = sym(&emu, "jni_string_len");
    let out = emu.call(len_fn, &args).unwrap();
    assert_eq!(out.ret as i32, 6);
}

#[test]
fn jni_byte_array_region_sum() {
    let mut emu = load_fixture();
    let args = emu
        .materialize_args(&[CliArg::Bytes(vec![1, 2, 3, 4, 250])], true)
        .unwrap();
    let f = sym(&emu, "jni_sum_bytes");
    let out = emu.call(f, &args).unwrap();
    assert_eq!(out.ret as i32, 260);
}

#[test]
fn jni_onload_registers_natives_and_they_call() {
    let mut emu = load_fixture();
    let out = emu.call_jni_onload().unwrap();
    assert_eq!(out.ret, 0x0001_0006, "JNI_VERSION_1_6");

    let natives = emu.discovered_natives();
    assert_eq!(natives.len(), 2, "RegisterNatives harvest: {natives:?}");
    let add = natives
        .iter()
        .find(|n| n.name == "native_add")
        .expect("native_add registered");
    assert_eq!(add.sig, "(II)I");
    assert_eq!(add.class, "com/example/Native");

    // Call the discovered native by address with the JNI convention.
    let args = emu
        .materialize_args(&[CliArg::Int(20), CliArg::Int(22)], true)
        .unwrap();
    let out = emu.call(add.addr, &args).unwrap();
    assert_eq!(out.ret as i32, 42);

    // native_xor mutates a jbyteArray through Region get/set.
    let xor = natives.iter().find(|n| n.name == "native_xor").unwrap();
    let args = emu
        .materialize_args(&[CliArg::Bytes(b"AB".to_vec()), CliArg::Int(0x20)], true)
        .unwrap();
    // args.x = [env, this, bytearray_handle, key]; keep the handle to inspect.
    let handle = args.x[2];
    let _ = emu.call(xor.addr, &args).unwrap();
    assert_eq!(emu.jni_bytes(handle).as_deref(), Some(b"ab".as_slice()));
}

#[test]
fn crash_dump_reports_pc_and_fault() {
    // ldr x0, [x1] ; ret   -- with x1 pointing at unmapped memory
    let code: [u8; 8] = [0x20, 0x00, 0x40, 0xF9, 0xC0, 0x03, 0x5F, 0xD6];
    let mut emu = Emulator::from_raw_code(&code, EmulatorOptions::default()).unwrap();
    let err = emu
        .call_function(BINARY_BASE, &[0, 0xdead_0000])
        .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("PC="), "dump must contain PC: {msg}");
    assert!(msg.contains("X1"), "dump must contain registers: {msg}");
    assert!(
        msg.contains("0xdead0000"),
        "dump must name the fault addr: {msg}"
    );
    assert!(
        msg.contains("backtrace:"),
        "dump must include a backtrace: {msg}"
    );
    assert!(msg.contains("#0"), "backtrace must have frame #0: {msg}");
}

#[test]
fn instruction_budget_stops_infinite_loop() {
    // b .  (tight self-loop)
    let code: [u8; 4] = [0x00, 0x00, 0x00, 0x14];
    let opts = EmulatorOptions {
        max_insns: 1_000,
        ..Default::default()
    };
    let mut emu = Emulator::from_raw_code(&code, opts).unwrap();
    let out = emu.call_function(BINARY_BASE, &[]).unwrap();
    let reason = out.stopped.expect("budget stop must be reported");
    assert!(reason.contains("instruction limit"), "got: {reason}");
}

#[test]
fn system_property_probes() {
    let mut emu = load_fixture();
    // ro.kernel.qemu must read as absent (anti-emulator checks).
    let f = sym(&emu, "is_qemu_prop");
    assert_eq!(emu.call_function(f, &[]).unwrap().ret as i32, 0);
    // SDK 34 served from the property table.
    let f = sym(&emu, "prop_sdk");
    assert_eq!(emu.call_function(f, &[]).unwrap().ret as i32, 34);
    // Unknown property -> length 0, no crash.
    let args = emu
        .materialize_args(&[CliArg::Str("no.such.prop".into())], false)
        .unwrap();
    let f = sym(&emu, "prop_len");
    assert_eq!(emu.call(f, &args).unwrap().ret as i32, 0);
}

#[test]
fn diff_snapshot_detects_secret_xor() {
    let mut emu = load_fixture();
    let before = emu.snapshot_writable();
    assert!(!before.is_empty(), "fixture must have a writable segment");

    let get_secret = sym(&emu, "get_secret");
    let secret_ptr = emu.call_function(get_secret, &[]).unwrap().ret;

    let xor_secret = sym(&emu, "xor_secret");
    let _ = emu.call_function(xor_secret, &[0xff]).unwrap();

    let diffs = emu.diff_snapshot(&before);
    assert!(!diffs.is_empty(), "xor_secret must change .data bytes");
    assert!(
        diffs
            .iter()
            .any(|(addr, _old, _new)| secret_ptr >= *addr && secret_ptr < *addr + 8),
        "a changed run must cover the secret at {secret_ptr:#x}: {diffs:?}"
    );
    // XOR again with the same key restores the original bytes.
    let mid = emu.snapshot_writable();
    let _ = emu.call_function(xor_secret, &[0xff]).unwrap();
    assert!(!emu.diff_snapshot(&mid).is_empty());
    assert!(
        emu.diff_snapshot(&before).is_empty(),
        "roundtrip restores bytes"
    );
}

#[test]
fn stack_args_beyond_eight() {
    let mut emu = load_fixture();
    let f = sym(&emu, "sum10l");
    let args: Vec<u64> = (1..=10u64).collect();
    let out = emu.call_function(f, &args).unwrap();
    assert_eq!(out.ret as i64, 55, "args 9..10 must arrive via the stack");
}

#[test]
fn tpidr_el0_canary_is_mapped() {
    // mrs x0, tpidr_el0 ; ldr x0, [x0, #0x28] ; ret
    let code: [u8; 12] = [
        0x40, 0xD0, 0x3B, 0xD5, // mrs x0, tpidr_el0
        0x00, 0x14, 0x40, 0xF9, // ldr x0, [x0, #0x28]
        0xC0, 0x03, 0x5F, 0xD6, // ret
    ];
    let mut emu = Emulator::from_raw_code(&code, EmulatorOptions::default()).unwrap();
    let out = emu.call_function(BINARY_BASE, &[]).unwrap();
    assert_eq!(out.ret, ohmyso::emulator::TLS_CANARY);
}

#[test]
fn cxa_guard_acquire_release_semantics() {
    let mut emu = load_fixture();
    let f = sym(&emu, "guarded_init_once");
    assert_eq!(emu.call_function(f, &[]).unwrap().ret as i32, 1234);
    assert_eq!(
        emu.call_function(f, &[]).unwrap().ret as i32,
        1234,
        "second call must see the guard as initialized"
    );
}

#[test]
fn cpp_operator_new_delete_roundtrip() {
    let mut emu = load_fixture();
    let f = sym(&emu, "cpp_alloc_roundtrip");
    assert_eq!(emu.call_function(f, &[]).unwrap().ret as i32, 4242);
}

#[test]
fn jni_field_storage_roundtrip() {
    let mut emu = load_fixture();
    // Fresh emulator: no stored value yet.
    let read_args = emu.materialize_args(&[], true).unwrap();
    let read_fn = sym(&emu, "jni_read_native_ptr");
    assert_eq!(emu.call(read_fn, &read_args).unwrap().ret as i64, 0);

    // Set via SetLongField (same dummy `this` handle), then read back.
    let set_args = emu
        .materialize_args(&[CliArg::Int(0x1122_3344)], true)
        .unwrap();
    let set_fn = sym(&emu, "jni_set_native_ptr");
    let _ = emu.call(set_fn, &set_args).unwrap();

    let read_args = emu.materialize_args(&[], true).unwrap();
    let out = emu.call(read_fn, &read_args).unwrap();
    assert_eq!(out.ret as i64, 0x1122_3344);
}

#[test]
fn loader_fixture_shape() {
    let info = ElfInfo::parse(include_bytes!("fixtures/libtest.so").to_vec()).unwrap();
    assert!(info.machine == 183);
    assert!(info.has_jni_onload());
    assert!(info.imports.iter().any(|n| n == "malloc"));
    assert_eq!(info.init_array.len(), 1);
    assert!(info.exports.contains_key("xor_buf"));
    let types: std::collections::HashSet<u32> = info.relocations.iter().map(|r| r.r_type).collect();
    assert!(types.contains(&1027), "RELATIVE relocs present: {types:?}");
    assert!(types.contains(&1026), "JUMP_SLOT relocs present: {types:?}");
}
