//! Minimal DEX parser: extracts (class, method) -> prototype signature maps
//! so `solve` can build correct argument templates for `Java_*` exports
//! (whose signatures are otherwise invisible from the `.so` alone).
//!
//! Only the read-only metadata sections are parsed (strings/types/protos/
//! methods/class_data method lists). Bytecode is never interpreted.

use std::collections::HashMap;

/// One method signature recovered from a DEX file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexMethodSig {
    /// Internal class path, e.g. `io/mrarm/yurai/msa/Account`.
    pub class: String,
    pub name: String,
    /// JNI-style signature, e.g. `(JLjava/lang/String;I)V`.
    pub sig: String,
}

/// All method signatures found in one DEX file.
#[derive(Debug, Default)]
pub struct DexInfo {
    pub methods: Vec<DexMethodSig>,
}

impl DexInfo {
    /// `(class, method) -> sig` lookup map.
    pub fn sig_map(&self) -> HashMap<(String, String), String> {
        self.methods
            .iter()
            .map(|m| ((m.class.clone(), m.name.clone()), m.sig.clone()))
            .collect()
    }

    pub fn find(&self, class: &str, method: &str) -> Option<&str> {
        self.methods
            .iter()
            .find(|m| m.class == class && m.name == method)
            .map(|m| m.sig.as_str())
    }
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn u16_at(&self, off: usize) -> Result<u16, String> {
        self.b
            .get(off..off + 2)
            .map(|s| u16::from_le_bytes([s[0], s[1]]))
            .ok_or_else(|| format!("dex truncated at u16@{off}"))
    }
    fn u32_at(&self, off: usize) -> Result<u32, String> {
        self.b
            .get(off..off + 4)
            .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
            .ok_or_else(|| format!("dex truncated at u32@{off}"))
    }
    fn uleb_at(&self, pos: &mut usize) -> Result<u32, String> {
        let mut result: u32 = 0;
        let mut shift = 0;
        loop {
            let byte = *self
                .b
                .get(*pos)
                .ok_or_else(|| "dex truncated in uleb128".to_string())?;
            *pos += 1;
            result |= ((byte & 0x7f) as u32) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift > 28 {
                return Err("uleb128 too long".into());
            }
        }
    }
    fn cstring_at(&self, off: usize) -> Result<String, String> {
        let mut pos = off;
        let _len = self.uleb_at(&mut pos)?; // utf16 length, not byte len
        let start = pos;
        while pos < self.b.len() && self.b[pos] != 0 {
            pos += 1;
        }
        Ok(String::from_utf8_lossy(&self.b[start..pos]).into_owned())
    }
}

/// Strip `L...;` descriptor framing to an internal class path.
fn class_path(descriptor: &str) -> String {
    descriptor
        .strip_prefix('L')
        .and_then(|s| s.strip_suffix(';'))
        .unwrap_or(descriptor)
        .to_string()
}

/// Parse one DEX image and recover all method signatures.
pub fn parse_dex(bytes: &[u8]) -> Result<DexInfo, String> {
    if bytes.len() < 0x70 || &bytes[0..4] != b"dex\n" {
        return Err("not a DEX file (bad magic)".into());
    }
    let r = Reader { b: bytes };
    let string_ids_size = r.u32_at(0x38)? as usize;
    let string_ids_off = r.u32_at(0x3C)? as usize;
    let type_ids_size = r.u32_at(0x40)? as usize;
    let type_ids_off = r.u32_at(0x44)? as usize;
    let proto_ids_size = r.u32_at(0x48)? as usize;
    let proto_ids_off = r.u32_at(0x4C)? as usize;
    let method_ids_size = r.u32_at(0x58)? as usize;
    let method_ids_off = r.u32_at(0x5C)? as usize;
    let class_defs_size = r.u32_at(0x60)? as usize;
    let class_defs_off = r.u32_at(0x64)? as usize;

    // strings
    let mut strings: Vec<String> = Vec::with_capacity(string_ids_size);
    for i in 0..string_ids_size {
        let data_off = r.u32_at(string_ids_off + i * 4)? as usize;
        strings.push(r.cstring_at(data_off)?);
    }
    let string_at = |idx: u32| -> Result<String, String> {
        strings
            .get(idx as usize)
            .cloned()
            .ok_or_else(|| format!("string index {idx} out of range"))
    };

    // types (descriptors)
    let mut types: Vec<String> = Vec::with_capacity(type_ids_size);
    for i in 0..type_ids_size {
        let desc_idx = r.u32_at(type_ids_off + i * 4)?;
        types.push(string_at(desc_idx)?);
    }
    let type_at = |idx: u32| -> Result<String, String> {
        types
            .get(idx as usize)
            .cloned()
            .ok_or_else(|| format!("type index {idx} out of range"))
    };

    // protos -> sig fragments
    let mut protos: Vec<String> = Vec::with_capacity(proto_ids_size);
    for i in 0..proto_ids_size {
        let base = proto_ids_off + i * 12;
        let return_ty = r.u32_at(base + 4)?;
        let params_off = r.u32_at(base + 8)? as usize;
        let mut params = String::new();
        if params_off != 0 {
            let count = r.u32_at(params_off)? as usize;
            for j in 0..count {
                let ty = r.u16_at(params_off + 4 + j * 2)?;
                params.push_str(&type_at(ty as u32)?);
            }
        }
        protos.push(format!("({}){}", params, type_at(return_ty)?));
    }

    // methods
    struct MethodRef {
        name: String,
        sig: String,
    }
    let mut methods: Vec<MethodRef> = Vec::with_capacity(method_ids_size);
    for i in 0..method_ids_size {
        let base = method_ids_off + i * 8;
        let proto_idx = r.u16_at(base + 2)? as usize;
        let name_idx = r.u32_at(base + 4)?;
        let sig = protos
            .get(proto_idx)
            .cloned()
            .ok_or_else(|| format!("proto index {proto_idx} out of range"))?;
        methods.push(MethodRef {
            name: string_at(name_idx)?,
            sig,
        });
    }

    // class_defs -> class_data encoded methods
    let mut out: Vec<DexMethodSig> = Vec::new();
    for c in 0..class_defs_size {
        let base = class_defs_off + c * 32;
        let class_ty = r.u32_at(base)?;
        let class_data_off = r.u32_at(base + 24)? as usize;
        if class_data_off == 0 {
            continue;
        }
        let class_name = class_path(&type_at(class_ty)?);
        let mut pos = class_data_off;
        let static_fields = r.uleb_at(&mut pos)?;
        let instance_fields = r.uleb_at(&mut pos)?;
        let direct_methods = r.uleb_at(&mut pos)?;
        let virtual_methods = r.uleb_at(&mut pos)?;
        // skip encoded fields (delta, access) x2
        for _ in 0..(static_fields + instance_fields) {
            let _ = r.uleb_at(&mut pos)?;
            let _ = r.uleb_at(&mut pos)?;
        }
        let mut method_idx: u32 = 0;
        for _ in 0..(direct_methods + virtual_methods) {
            let delta = r.uleb_at(&mut pos)?;
            method_idx = method_idx.wrapping_add(delta);
            let _access = r.uleb_at(&mut pos)?;
            let _code_off = r.uleb_at(&mut pos)?;
            if let Some(m) = methods.get(method_idx as usize) {
                out.push(DexMethodSig {
                    class: class_name.clone(),
                    name: m.name.clone(),
                    sig: m.sig.clone(),
                });
            }
        }
    }

    Ok(DexInfo { methods: out })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixture_dex() {
        let dex = parse_dex(include_bytes!("../tests/fixtures/min.dex")).unwrap();
        assert_eq!(
            dex.find("io/mrarm/yurai/msa/Account", "nativeGetPUID"),
            Some("()Ljava/lang/String;")
        );
        assert_eq!(
            dex.find("io/mrarm/yurai/msa/AccountManager", "nativeAddAccount"),
            Some("(JLjava/lang/String;I)V")
        );
        assert_eq!(dex.find("no/Class", "nope"), None);
        let map = dex.sig_map();
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_dex(b"not a dex file at all......").is_err());
        assert!(parse_dex(&[]).is_err());
    }
}
