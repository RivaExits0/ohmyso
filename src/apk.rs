//! APK (ZIP) reading: enumerate embedded ARM64 `.so` libraries, extract
//! them, and merge DEX method signatures from `classes*.dex` entries.
//!
//! This is the "take the whole APK" front door: fingerprinted libraries
//! plus the Java-side signatures needed to call their JNI exports properly.

use std::collections::HashMap;
use std::io::{Cursor, Read};

use crate::dex::{DexInfo, parse_dex};
use crate::loader::ElfInfo;

/// One ARM64 library found inside an APK.
pub struct ApkLib {
    /// ZIP entry path, e.g. `lib/arm64-v8a/libfoo.so`.
    pub entry: String,
    /// Size in bytes.
    pub size: u64,
    /// Parsed ELF description (includes the raw file bytes).
    pub info: ElfInfo,
}

fn open_archive(apk: &[u8]) -> Result<zip::ZipArchive<Cursor<&[u8]>>, String> {
    zip::ZipArchive::new(Cursor::new(apk)).map_err(|e| format!("not a valid ZIP/APK: {e}"))
}

/// List every parseable AArch64 `.so` under `lib/arm64-v8a/` in the APK.
pub fn list_arm64_libs(apk: &[u8]) -> Result<Vec<ApkLib>, String> {
    let mut ar = open_archive(apk)?;
    let mut out = Vec::new();
    for i in 0..ar.len() {
        let mut f = ar.by_index(i).map_err(|e| e.to_string())?;
        let name = f.name().to_string();
        if !name.starts_with("lib/arm64-v8a/") || !name.ends_with(".so") {
            continue;
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_err() {
            continue;
        }
        if let Ok(info) = ElfInfo::parse(buf) {
            let size = info.bytes.len() as u64;
            out.push(ApkLib {
                entry: name,
                size,
                info,
            });
        }
    }
    out.sort_by(|a, b| a.entry.cmp(&b.entry));
    Ok(out)
}

/// Read one ZIP entry verbatim.
pub fn read_entry(apk: &[u8], entry: &str) -> Result<Vec<u8>, String> {
    let mut ar = open_archive(apk)?;
    let mut f = ar
        .by_name(entry)
        .map_err(|e| format!("entry {entry:?} not found: {e}"))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

/// Parse every `classes*.dex` entry (failures are skipped, not fatal).
pub fn dex_infos(apk: &[u8]) -> Vec<DexInfo> {
    let Ok(mut ar) = open_archive(apk) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for i in 0..ar.len() {
        let Ok(mut f) = ar.by_index(i) else { continue };
        let name = f.name().to_string();
        let base = name.rsplit('/').next().unwrap_or(&name);
        if !(base.starts_with("classes") && base.ends_with(".dex")) {
            continue;
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_ok() {
            if let Ok(info) = parse_dex(&buf) {
                out.push(info);
            }
        }
    }
    out
}

/// Merged `(class, method) -> signature` map across all DEX files.
pub fn sig_map(apk: &[u8]) -> HashMap<(String, String), String> {
    let mut map = HashMap::new();
    for dex in dex_infos(apk) {
        map.extend(dex.sig_map());
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn build_test_apk() -> Vec<u8> {
        let lib = include_bytes!("../tests/fixtures/libtest.so");
        let dex = include_bytes!("../tests/fixtures/min.dex");
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("lib/arm64-v8a/libtest.so", opts).unwrap();
            zw.write_all(lib).unwrap();
            zw.start_file("lib/armeabi-v7a/libtest.so", opts).unwrap();
            zw.write_all(lib).unwrap();
            zw.start_file("classes.dex", opts).unwrap();
            zw.write_all(dex).unwrap();
            zw.finish().unwrap();
        }
        cursor.into_inner()
    }

    #[test]
    fn lists_only_arm64_libs() {
        let apk = build_test_apk();
        let libs = list_arm64_libs(&apk).unwrap();
        assert_eq!(libs.len(), 1);
        assert_eq!(libs[0].entry, "lib/arm64-v8a/libtest.so");
        assert!(libs[0].info.exports.contains_key("add_ints"));
        assert!(libs[0].size > 0);
    }

    #[test]
    fn dex_sig_map_from_apk() {
        let apk = build_test_apk();
        let map = sig_map(&apk);
        assert_eq!(
            map.get(&(
                "io/mrarm/yurai/msa/AccountManager".to_string(),
                "nativeAddAccount".to_string()
            ))
            .map(|s| s.as_str()),
            Some("(JLjava/lang/String;I)V")
        );
    }

    #[test]
    fn read_entry_roundtrip() {
        let apk = build_test_apk();
        let buf = read_entry(&apk, "lib/arm64-v8a/libtest.so").unwrap();
        assert_eq!(&buf[..4], b"\x7fELF");
        assert!(read_entry(&apk, "nope.so").is_err());
    }
}
