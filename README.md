# ohmyso — `.so` çözücü deney masası

Android ARM64 `.so` dosyalarını cihaz, QEMU full-system veya JVM olmadan,
Rust + [Unicorn](https://www.unicorn-engine.org/) üzerinde koşturan CLI-first
emülatör ve JNI çözücü. Mantık bir "çözücü deneyci" gibi çalışır:
**statiğe bak → keşif yap (init/onload) → izole denemeler koş → argümanları
ve mock cevapları kurcalayarak tekrarla.**

## Hızlı başlangıç

Önkoşullar: Rust 1.100+, `cmake`, `pkg-config`, `libclang` (bindgen için;
örn. `apt install libclang-dev pkg-config cmake`).

```sh
cargo build --release        # veya: cargo build
BIN=./target/release/ohmyso  # debug: ./target/debug/ohmyso

$BIN doctor libfoo.so        # parmak izi + risk bayrakları + deney planı
$BIN info   libfoo.so        # segment/bölüm/sembol/reloc listesi
$BIN solve  libfoo.so        # keşif + her Java_*/native'i taze emülatörde dene
$BIN disasm libfoo.so --func Java_com_example_Foo_bar --count 32
$BIN strings libfoo.so -k ro.build -n 4
$BIN fuzz  libfoo.so --func fn --jni --args bytes:0011 --count 64
```

Tek atımlık deney:

````sh
$BIN run libfoo.so --func add_ints --args int:40 --args int:2 --ret int
# -> 42

$BIN run libfoo.so --run-init --jni-onload --func JNI_OnLoad \
    --trace-jni --trace-libc     # init + RegisterNatives hasadı

$BIN run libfoo.so --func Java_com_example_Foo_bar --jni \
    --args str:"secret" --args bytes:deadbeef \
    --ret jstring --mock 'com/x/Foo#check()Z=false'
````

## Deney döngüsü

1. **`doctor`** — mimari, `JNI_OnLoad` var mı, `Java_*` sayısı, `.init_array`
   sayısı, import risk bayrakları (anti-debug, dosya, dynamic-load, …) ve
   anahtar kelimeli string süpürmesi (`/proc/`, `ptrace`, `frida`, `sha256`…)
   + senin `.so`'na özel komut şablonları. Kod çalıştırmaz.
2. **`solve`** — *keşif fazı*: taze emülatörde `.init_array`'i koşar,
   `JNI_OnLoad(JavaVM*, NULL)` çağırır, `RegisterNatives` ile kaydedilen
   `{class, name, signature, fnPtr}` üçlülerini ve native'in dokunduğu Java
   API yüzeyini (`FindClass`, `GetMethodID`, …) toplar ve her native'in
   JNI imzasından hazır `--args` şablonu önerir; `--args` şablonu
   verilmezse denemede bu önerileri otomatik kullanır. `--session` ile
   sınıf gruplarında `nativeCreate` önce koşar, dönen pointer JNI field
   storage + J parametreleriyle zincirlenir. *Deneme fazı*: her
   `Java_*` export'unu ve keşfedilen native'i **ayrı, taze emülatörde**,
   senin `--args` şablonunla çağırır; çöken hedef döngüyü öldürmez.
3. **`run`** — tek hedefi isimle (`--func`), keşfedilen native ismiyle
   (`--func native_add` veya `native:native_add`) ya da ham offset ile
   (`--offset 0x1234` ELF vaddr; `0x40xxxx` guest adresi) koşar.
   `--diff-data` çağrı sonrası writable segmentlerde değişen byte'ları
   raporlar (yerinde decrypt'in imzası), `--repeat N` aynı emülatörde
   N kez çağırır (stateful sayaçlar için).
4. **`fuzz`** — son `str:`/`bytes:`/`file:` argümanını deterministik
   olarak mutasyonlar (aynı `--seed` + round = aynı girdi, crash replay
   edilebilir); her round taze emülatör, özet dönüş/fault'a göre gruplar.
5. **Statik yardımcılar** — `strings` (offset'li, `-k` filtreli), `symbols`
   (substring filtreli export/import listesi), `dump` (reloc sonrası guest
   bellek hexdump'ı), `disasm` (Capstone ile ARM64 sökümü).
6. **`apk`** — APK'nın tamamını alır: tüm arm64 `.so`'lar parmak izlenir,
   `classes*.dex`'ten metot imzaları çıkarılır; `--extract` ile lib'ler
   indirilir, `--solve <pattern>` ile seçilen lib imzaları bağlı şekilde
   (opsiyonel `--session`) çözülür. `solve --dex <file>` tekil `.so` için de
   aynı imza desteğini verir.

## Argümanlar ve dönüş tipleri

`--args` tekrarlanabilir, tipli sözdizimi:

| Yazım | Anlam |
|---|---|
| `int:42` / `hex:0x1337` / `ptr:0x…` | tamsayı (X reg.) |
| `str:"metin"` | `--jni` açıksa `jstring` handle, değilse heap'te C-string |
| `bytes:deadbeef` / `file:input.bin` | `jbyteArray` veya heap buffer |
| `float:1.5` / `double:2.5` | S/D register'ları |
| `bool:true`, `null`, `class:com/x/Foo`, `obj:com/x/Foo` | yardımcı tipler |

`--ret`: `void`, `int`, `i32`, `hex`, `bool`, `jstring`, `jbytearray`,
`cstring`, `hexdump:64`.

JNI düzeninde `--jni`, `X0=JNIEnv*`, `X1=obj` enjekte eder; kullanıcının
argümanları `X2`'den başlar. `JNI_OnLoad` hedefi özel ele alınır:
`X0=JavaVM*`, `X1=NULL`.

Java metot/alan mock'ları (`Call*Method*` ve `Get*Field` dönüşleri):

```sh
--mock 'com/x/Foo#bar()I=7' \
--mock 'com/x/Foo#getName=str:bob' \
--mock 'check=true'                 # anahtar esnek eşleşir
--mock-json mocks.json              # {"com/x/Foo#bar()I": 7, "name": "bob"}
```

Mock yoksa varsayılanlar "çözücü dostu": object metotlar boş (non-null)
obje, boolean `true`, sayısallar `0` döner.

## Ortam mock'ları

- **Bellek haritası:** `.so` @ `0x400000`, heap @ `0x10000000` (64 MiB,
  deterministik bump/free-list), stack @ `0x70000000` (8 MiB, 16-b hizalı),
  trap sayfası @ `0x90000000`, `LR=STOP_ADDR 0xFFFF0000`.
- **JNI:** 237 slotluk gerçek `JNINativeInterface` sırası (örn.
  `NewStringUTF=167`, `RegisterNatives=215`), `JavaVM` GetEnv/Attach/Detach,
  `0x1001`'den başlayan handle tablosu.
- **Bionic libc:** malloc/calloc/realloc/free, memcpy/memset/strlen/strcpy…,
  printf ailesi (`%s %d %x %f …`), `__android_log_*` (terminalde basılır),
  zaman/rastgele. Bilinmeyen import **çökertmez**: bir kez uyarıp `0` döner.
- **Anti-debug:** `ptrace`/`prctl` → `0`; `/proc/self/maps|status|cmdline`
  temiz kukla içerik (`TracerPid: 0`). Gerçek dosya gerekiyorsa
  `OHMYSO_FS_ROOT=/path/to/root` ile host dizini eşlenebilir.
  `__system_property_get` makul bir Pixel profiline cevap verir
  (`ro.kernel.qemu` boş!), `getauxval` AT_PAGESZ/HWCAP/PLATFORM sunar.
- **Syscall:** `SVC #0` yakalanır (openat/read/write/mmap/clock_gettime/
  getrandom/exit…); bilinmeyenler `0` stub'dır.
- **TLS:** `TPIDR_EL0` guest bloğu (stack canary `+0x28`'de), `__tls_get_addr`,
  `__cxa_guard_*` ve C++ `operator new/delete` gerçek semantikle uygulanır.
- **İzleme:** `--trace-jni`, `--trace-libc`, `--trace-asm`;
  `--max-insns` sonsuz döngüyü keser. Çökmede PC/LR/SP/X0–X30 ve fault
  adresi dökülür.

## Mimari

```
ohmyso/
├─ Cargo.toml            # edition 2024, rust-version 1.100
├─ src/
│  ├─ main.rs            # clap CLI: info/doctor/run/solve/fuzz/strings/…
│  ├─ lib.rs
│  ├─ memory.rs          # adres haritası + HeapAllocator (unit testli)
│  ├─ loader.rs          # goblin ELF64 parse, RELA, .init_array, triyaj
│  ├─ emulator.rs        # Unicorn, HOOK_BASE dispatch, AAPCS64, crash dump
│  ├─ apk.rs / dex.rs    # ZIP/APK okuma + DEX imza haritası
│  ├─ fuzz.rs            # deterministik mutasyon (seed+round → aynı girdi)
│  ├─ libc_hooks.rs      # Bionic stub'ları + syscall köprüsü + printf motoru
│  └─ jni/mod.rs         # 237 slot, handle tablosu, RegisterNatives hasadı
└─ tests/
   ├─ integration.rs     # 12 entegrasyon testi
   └─ fixtures/          # testlib.c + derlenmiş AArch64 libtest.so
```

Bağımlılıklar: `unicorn-engine 2.1.5` (sadece `arch_aarch64`),
`goblin 0.10.7`, `clap 4.6.10` (derive), `capstone 0.14` (sadece arm64),
`zip 2.1` (sadece deflate), `anyhow`, `thiserror`, `tracing`, `hex`, `bytes`.

## Bilinen kısıtlar (dürüst liste)

- Thread'ler koşmaz: `pthread_create` ve `clone()` stub'lanır (log basılır).
  Watchdog thread'i bekleyen init'ler genelde bu yüzden takılmaz.
- `qsort`/`bsearch` ve `pthread_once` routine'leri gibi **guest callback**
  gerektiren işler Unicorn içinde yeniden girilemediği için stub'dır.
- `va_list` argümanları ilk qword'lerden yaklaşık okunur (AArch64 va_list
  yapısının tam modeli yoktur); `printf`'in yaygın şekilleri çalışır.
- `IRELATIVE`/IFUNC resolver'ları önceden çağrılmaz (glibc gibi kitaplıklarda
  export'a doğrudan çağrı resolver adresini dönebilir). Android/Bionic
  `.so`'larında nadirdir.
- TLS reloc'ları `0` yazılır; `DT_INIT` + `.init_array` koşulur
  (bölüm başlıkları yoksa `DT_INIT_ARRAY` dynamic etiketinden okunur).
- Stack'e taşan argümanlar 8-byte slot varsayılır; 8'den fazla 32-bit
  argümanı olan imzalar için pointer-boyutu argümanlar kullanın.
- Syscall kapsamı bilinçli olarak alt kümedir; geri kalanı `0` stub'dır.

## Gerçek APK testi (2026-12-23)

`tb_dbg.apk` (39 MB, 82 `.so`) içinden çıkarılan kütüphanelerle uçtan uca:

- **`libyurai.so` (arm64, 2,9 MB, 8762 reloc, 37 `Java_*`)**: `JNI_OnLoad`
  38 komutta başarıyla tamamlandı (`0x10002`). İzole `solve` denemesinde
  **24/37 export temiz koştu**; `apk --solve libyurai --session` ile DEX
  imzaları + create→use zinciri bağlıyken **26/37 temiz** (create'ler heap
  objesi döndürdü, `nativeCopyLibraryToMemory` jstring üretti,
  destroy'lar gerçek iş yaptı). Kalanlar, Account gibi sınıflar-arası
  native pointer + uygulama verisi bekleyen fonksiyonlarda null+offset
  okuması — Java tarafının gerçek argümanları/çağrı sırası gerekir.
- **`libtoolbox-*.so` (arm64)**: 26 C++ constructor'lı, `libminecraftpe.so`'ya
  bağımlı bir hook kütüphanesi. İlk constructor'lar artık derin koşuyor
  (14k+ komut) ama kurulum oyun süreci/thread'leri ve oyun kütüphanelerinin
  sembollerini beklediği için tam init bu ortamda tamamlanmıyor (veri
  bağımlı decoder buffer'ında duruyor; sanal çağrı üzerinden boş bölgeye
  spin gözlendi). `ohmyso apk <apk>` 46 lib'in tamamını parmak izler ve
  25921 DEX imzası çıkarır.
- **32-bit `libyurai.so` (armeabi-v7a)**: arch reddi mesajıyla temizce
  elendi.

Bu testler üç gerçek bug'ı ortaya çıkarıp düzeltildi: guest TLS bloğu +
`TPIDR_EL0` canary (`+0x28`), C++ `operator new/delete`, libc++
`__next_prime`. Malloc geri dönüşüm blokları da artık sıfırlanıyor.

## Testler

```sh
cargo test   # 31 unit + 19 integration (50 test)
```

Entegrasyon senaryoları: tamsayı/XOR döngüsü, `malloc+strcpy+strlen`
roundtrip'i (PLT→trap), `.init_array` var/yok farkı, JNI
`NewStringUTF`/`GetStringUTFChars`/`GetByteArrayRegion` roundtrip'leri,
`JNI_OnLoad`→`RegisterNatives` hasadı + keşfedilen native'i çağırma,
çökme dökümü (backtrace'li), instruction-budget ile sonsuz döngü kesme,
system-property propları, 8+ argümanda stack geçişi ve diff-snapshot.

Fixture'ı yeniden üretmek için:

```sh
aarch64-linux-gnu-gcc -shared -fPIC -nostdlib -fno-stack-protector \
  -fno-builtin -Wl,-soname,libtest.so \
  -o tests/fixtures/libtest.so tests/fixtures/testlib.c
```
