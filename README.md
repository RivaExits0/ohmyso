# ohmyso — `.so` resolver experiment bench

A CLI-first emulator and JNI resolver that runs Android ARM64 `.so` files on Rust + [Unicorn](https://www.unicorn-engine.org/) without a device, QEMU full-system, or JVM. The workflow acts like a "resolver experimenter": **inspect the static → perform discovery (init/onload) → run isolated trials → iterate by fiddling with arguments and mock responses.**

## Quick start

Prerequisites: Rust 1.100+, `cmake`, `pkg-config`, `libclang` (for bindgen; e.g. `apt install libclang-dev pkg-config cmake`).

```sh
cargo build --release        # or: cargo build
BIN=./target/release/ohmyso  # debug: ./target/debug/ohmyso

$BIN doctor libfoo.so        # fingerprint + risk flags + experiment plan
$BIN info   libfoo.so        # segment/section/symbol/reloc list
$BIN solve  libfoo.so        # discovery + try each Java_*/native in a fresh emulator
$BIN disasm libfoo.so --func Java_com_example_Foo_bar --count 32
$BIN strings libfoo.so -k ro.build -n 4
$BIN fuzz  libfoo.so --func fn --jni --args bytes:0011 --count 64
```

Single-shot experiment:

````sh
$BIN run libfoo.so --func add_ints --args int:40 --args int:2 --ret int
# -> 42

$BIN run libfoo.so --run-init --jni-onload --func JNI_OnLoad \
    --trace-jni --trace-libc     # init + RegisterNatives harvesting

$BIN run libfoo.so --func Java_com_example_Foo_bar --jni \
    --args str:"secret" --args bytes:deadbeef \
    --ret jstring --mock 'com/x/Foo#check()Z=false'
````

## Experiment cycle

1. **`doctor`** — reports architecture, whether `JNI_OnLoad` exists, number of `Java_*` exports, number of `.init_array` entries, import risk flags (anti-debug, file, dynamic-load, …) and a keyword string sweep (`/proc/`, `ptrace`, `frida`, `sha256`…) + command templates specific to your `.so`. Does not execute code.
2. **`solve`** — discovery phase: runs the `.init_array` in a fresh emulator, calls `JNI_OnLoad(JavaVM*, NULL)`, collects the `{class, name, signature, fnPtr}` tuples registered via `RegisterNatives` and the Java API surface the native touches (`FindClass`, `GetMethodID`, …), and suggests ready `--args` templates from each native's JNI signature; if a `--args` template is not provided, these suggestions are used automatically during trials. With `--session`, in class groups `nativeCreate` is run first and the returned pointer is chained into JNI field storage + Java parameters. Trial phase: calls each `Java_*` export and each discovered native in a separate, fresh emulator, using your `--args` template; a crashing target does not kill the loop.
3. **`run`** — runs a single target by name (`--func`), by discovered native name (`--func native_add` or `native:native_add`) or by raw offset (`--offset 0x1234` ELF vaddr; `0x40xxxx` guest address). `--diff-data` reports bytes changed in writable segments after the call (a signature of in-place decryption), `--repeat N` calls N times in the same emulator (for stateful counters).
4. **`fuzz`** — deterministically mutates the last `str:`/`bytes:`/`file:` argument (same `--seed` + round = same input, crash replayable); each round uses a fresh emulator, groups based on summary return/fault.
5. **Static helpers** — `strings` (with offsets, `-k` filtered), `symbols` (export/import list filtered by substring), `dump` (guest memory hexdump after relocations), `disasm` (ARM64 disassembly with Capstone).
6. **`apk`** — takes the whole APK: fingerprints all arm64 `.so`s, extracts method signatures from `classes*.dex`; with `--extract` the libs are downloaded, with `--solve <pattern>` selected lib signatures are solved in a linked manner (optional `--session`). `solve --dex <file>` provides the same signature support for a single `.so`.

## Arguments and return types

`--args` is repeatable, typed syntax:

| Syntax | Meaning |
|---|---|
| `int:42` / `hex:0x1337` / `ptr:0x…` | integer (X register) |
| `str:"text"` | if `--jni` is on, a `jstring` handle, otherwise a C-string on the heap |
| `bytes:deadbeef` / `file:input.bin` | `jbyteArray` or a heap buffer |
| `float:1.5` / `double:2.5` | S/D registers |
| `bool:true`, `null`, `class:com/x/Foo`, `obj:com/x/Foo` | helper types |

`--ret`: `void`, `int`, `i32`, `hex`, `bool`, `jstring`, `jbytearray`,
`cstring`, `hexdump:64`.

In JNI mode `--jni`, it injects `X0=JNIEnv*`, `X1=obj`; the user's arguments
start at `X2`. The `JNI_OnLoad` target is handled specially:
`X0=JavaVM*`, `X1=NULL`.

Java method/field mocks (return values for `Call*Method*` and `Get*Field`):

```sh
--mock 'com/x/Foo#bar()I=7' \
--mock 'com/x/Foo#getName=str:bob' \
--mock 'check=true'                 # key matches flexibly
--mock-json mocks.json              # {"com/x/Foo#bar()I": 7, "name": "bob"}
```

If no mock is provided, defaults are "resolver-friendly": instance methods
return an empty (non-null) object, booleans `true`, numerics `0`.

## Environment mocks

- Memory map: `.so` at `0x400000`, heap at `0x10000000` (64 MiB,
  deterministic bump/free-list), stack at `0x70000000` (8 MiB, 16-byte aligned),
  trap page at `0x90000000`, `LR=STOP_ADDR 0xFFFF0000`.
- JNI: a real `JNINativeInterface` table with 237 slots (e.g.
  `NewStringUTF=167`, `RegisterNatives=215`), `JavaVM` GetEnv/Attach/Detach,
  a handle table starting at `0x1001`.
- Bionic libc: malloc/calloc/realloc/free, memcpy/memset/strlen/strcpy…,
  the printf family (`%s %d %x %f …`), `__android_log_*` (printed to the terminal),
  time/random. Unknown imports do **not** crash: they warn once and return `0`.
- Anti-debug: `ptrace`/`prctl` → `0`; `/proc/self/maps|status|cmdline`
  contain clean mock content (`TracerPid: 0`). If a real file is required,
  a host directory can be mounted with `OHMYSO_FS_ROOT=/path/to/root`.
  `__system_property_get` responds with a reasonable Pixel profile
  (`ro.kernel.qemu` is empty!), `getauxval` provides AT_PAGESZ/HWCAP/PLATFORM.
- Syscall: `SVC #0` is intercepted (openat/read/write/mmap/clock_gettime/
  getrandom/exit…); unknown ones are a `0` stub.
- TLS: a guest `TPIDR_EL0` block (stack canary at `+0x28`), `__tls_get_addr`,
  `__cxa_guard_*` and C++ `operator new/delete` are implemented with real semantics.
- Tracing: `--trace-jni`, `--trace-libc`, `--trace-asm`;
  `--max-insns` cuts off infinite loops. On crash the PC/LR/SP/X0–X30 and fault
  address are dumped.

## Architecture

```
ohmyso/
├─ Cargo.toml            # edition 2024, rust-version 1.100
├─ src/
│  ├─ main.rs            # clap CLI: info/doctor/run/solve/fuzz/strings/…
│  ├─ lib.rs
│  ├─ memory.rs          # address map + HeapAllocator (unit-tested)
│  ├─ loader.rs          # goblin ELF64 parse, RELA, .init_array, triage
│  ├─ emulator.rs        # Unicorn, HOOK_BASE dispatch, AAPCS64, crash dump
│  ├─ apk.rs / dex.rs    # ZIP/APK reading + DEX signature map
│  ├─ fuzz.rs            # deterministic mutation (seed+round → same input)
│  ├─ libc_hooks.rs      # Bionic stubs + syscall bridge + printf engine
│  └─ jni/mod.rs         # 237 slots, handle table, RegisterNatives harvesting
└─ tests/
   ├─ integration.rs     # 12 integration tests
   └─ fixtures/          # testlib.c + compiled AArch64 libtest.so
```

Dependencies: `unicorn-engine 2.1.5` (only `arch_aarch64`),
`goblin 0.10.7`, `clap 4.6.10` (derive), `capstone 0.14` (arm64 only),
`zip 2.1` (deflate only), `anyhow`, `thiserror`, `tracing`, `hex`, `bytes`.

## Known limitations (honest list)

- Threads do not run: `pthread_create` and `clone()` are stubbed (a log is emitted).
  Inits that wait for a watchdog thread generally do not hang for this reason.
- Operations that require guest callbacks, such as `qsort`/`bsearch` and `pthread_once`
  routines, are stubbed because they cannot be re-entered inside Unicorn.
- `va_list` arguments are read approximately from the first qwords (there is no full model
  of the AArch64 `va_list` structure); common forms of `printf` work.
- `IRELATIVE`/IFUNC resolvers are not called in advance (in libraries like glibc the
  resolver may return the resolver address directly to the export). They are rare in
  Android/Bionic `.so` files.
- TLS relocations are written as `0`; `DT_INIT` + `.init_array` are executed
  (if section headers are absent they are read from the `DT_INIT_ARRAY` dynamic tag).
- Arguments spilled to the stack are assumed to occupy 8-byte slots; for signatures with
  more than eight 32-bit arguments use pointer-sized arguments.
- The syscall coverage is intentionally a subset; the remainder are stubbed to `0`.

## Real APK test (2026-12-23)

End-to-end with libraries extracted from `tb_dbg.apk` (39 MB, 82 `.so`):

- **`libyurai.so` (arm64, 2.9 MB, 8762 reloc, 37 `Java_*`)**: `JNI_OnLoad`
  completed successfully in 38 instructions (`0x10002`). In an isolated `solve` attempt
  **24/37 exports ran cleanly**; with `apk --solve libyurai --session` while DEX
  signatures + the create→use chain were connected **26/37 were clean** (creates returned
  heap objects, `nativeCopyLibraryToMemory` produced a jstring, destroys performed real work).
  The remainder involve functions that expect cross-class native pointers + application data,
  e.g. Account, which perform null+offset reads — the Java side's real arguments/call order are required.
- **`libtoolbox-*.so` (arm64)**: a hook library with 26 C++ constructors, dependent on `libminecraftpe.so`.
  The initial constructors now run deeply (14k+ instructions) but full init is not completed in this environment
  because setup waits for the game process/threads and the symbols of the game libraries (it stalls in a data-dependent
  decoder buffer; a spin into an unmapped area via a virtual call was observed). `ohmyso apk <apk>` fingerprints all
  46 libs and extracts 25921 DEX signatures.
- **32-bit `libyurai.so` (armeabi-v7a)**: cleanly discarded with an arch rejection message.

These tests exposed three real bugs which were fixed: the guest TLS block + `TPIDR_EL0` canary (`+0x28`), C++ `operator new/delete`,
libc++ `__next_prime`. Malloc recycled blocks are now zeroed as well.

## Tests

```sh
cargo test   # 31 unit + 19 integration (50 tests)
```

Integration scenarios: integer/XOR loop, `malloc+strcpy+strlen` roundtrip (PLT→trap), presence/absence of `.init_array`,
JNI `NewStringUTF`/`GetStringUTFChars`/`GetByteArrayRegion` roundtrips, `JNI_OnLoad`→`RegisterNatives` harvesting + invoking discovered native,
crash dump (with backtrace), killing infinite loops with an instruction budget, system-property props, stack passing with 8+ arguments and diff-snapshot.

To reproduce the fixture:

```sh
aarch64-linux-gnu-gcc -shared -fPIC -nostdlib -fno-stack-protector \
  -fno-builtin -Wl,-soname,libtest.so \
  -o tests/fixtures/libtest.so tests/fixtures/testlib.c
```
