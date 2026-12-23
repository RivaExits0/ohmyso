//! JNI environment mock: fake `JavaVM`/`JNIEnv`, handle table and dispatch
//! for every `JNINativeInterface` slot.
//!
//! Solver notes baked in here:
//! * `FindClass` / `Get*MethodID` / `Get*FieldID` / `RegisterNatives` always
//!   log (even without `--trace-jni`): they reveal the Java API surface and
//!   the dynamically registered native names — the two things a solver is
//!   usually after.
//! * `Call*Method*` returns configurable mocks (`--mock` / `--mock-json`),
//!   defaulting to solver-friendly values (non-null object, boolean true).
//! * `RegisterNatives` harvests `{name, signature, fnPtr}` triples from
//!   guest memory into [`DiscoveredNative`]s so `run --func <name>` and
//!   `solve` can call dynamically registered natives by name.

use std::collections::HashMap;

use unicorn_engine::Unicorn;
use unicorn_engine::unicorn_const::RegisterARM64;

use crate::emulator::{Shared, gm_read, gm_read_cstr, gm_write};
use crate::memory::STOP_ADDR;

/// `JNI_VERSION_1_6`.
pub const JNI_VERSION_1_6: u64 = 0x0001_0006;
/// `JNI_OK`.
pub const JNI_OK: u64 = 0;

/// The 237 `JNINativeInterface` slots in official `jni.h` order
/// (4 reserved + 228 classic + JNI 1.6 `GetObjectRefType` + module/thread/
/// large-UTF8/value-class additions). Index = pointer offset / 8.
///
/// Key indices a solver depends on: FindClass=6, GetMethodID=33,
/// GetFieldID=94, GetStaticMethodID=113, GetStaticFieldID=144,
/// NewStringUTF=167, GetStringUTFLength=168, GetStringUTFChars=169,
/// GetArrayLength=171, NewByteArray=176, GetByteArrayElements=184,
/// ReleaseByteArrayElements=192, GetByteArrayRegion=200,
/// SetByteArrayRegion=208, RegisterNatives=215, GetJavaVM=219.
pub const JNI_FUNC_NAMES: &[&str] = &[
    "reserved0",                     // 0
    "reserved1",                     // 1
    "reserved2",                     // 2
    "reserved3",                     // 3
    "GetVersion",                    // 4
    "DefineClass",                   // 5
    "FindClass",                     // 6
    "FromReflectedMethod",           // 7
    "FromReflectedField",            // 8
    "ToReflectedMethod",             // 9
    "GetSuperclass",                 // 10
    "IsAssignableFrom",              // 11
    "ToReflectedField",              // 12
    "Throw",                         // 13
    "ThrowNew",                      // 14
    "ExceptionOccurred",             // 15
    "ExceptionDescribe",             // 16
    "ExceptionClear",                // 17
    "FatalError",                    // 18
    "PushLocalFrame",                // 19
    "PopLocalFrame",                 // 20
    "NewGlobalRef",                  // 21
    "DeleteGlobalRef",               // 22
    "DeleteLocalRef",                // 23
    "IsSameObject",                  // 24
    "NewLocalRef",                   // 25
    "EnsureLocalCapacity",           // 26
    "AllocObject",                   // 27
    "NewObject",                     // 28
    "NewObjectV",                    // 29
    "NewObjectA",                    // 30
    "GetObjectClass",                // 31
    "IsInstanceOf",                  // 32
    "GetMethodID",                   // 33
    "CallObjectMethod",              // 34
    "CallObjectMethodV",             // 35
    "CallObjectMethodA",             // 36
    "CallBooleanMethod",             // 37
    "CallBooleanMethodV",            // 38
    "CallBooleanMethodA",            // 39
    "CallByteMethod",                // 40
    "CallByteMethodV",               // 41
    "CallByteMethodA",               // 42
    "CallCharMethod",                // 43
    "CallCharMethodV",               // 44
    "CallCharMethodA",               // 45
    "CallShortMethod",               // 46
    "CallShortMethodV",              // 47
    "CallShortMethodA",              // 48
    "CallIntMethod",                 // 49
    "CallIntMethodV",                // 50
    "CallIntMethodA",                // 51
    "CallLongMethod",                // 52
    "CallLongMethodV",               // 53
    "CallLongMethodA",               // 54
    "CallFloatMethod",               // 55
    "CallFloatMethodV",              // 56
    "CallFloatMethodA",              // 57
    "CallDoubleMethod",              // 58
    "CallDoubleMethodV",             // 59
    "CallDoubleMethodA",             // 60
    "CallVoidMethod",                // 61
    "CallVoidMethodV",               // 62
    "CallVoidMethodA",               // 63
    "CallNonvirtualObjectMethod",    // 64
    "CallNonvirtualObjectMethodV",   // 65
    "CallNonvirtualObjectMethodA",   // 66
    "CallNonvirtualBooleanMethod",   // 67
    "CallNonvirtualBooleanMethodV",  // 68
    "CallNonvirtualBooleanMethodA",  // 69
    "CallNonvirtualByteMethod",      // 70
    "CallNonvirtualByteMethodV",     // 71
    "CallNonvirtualByteMethodA",     // 72
    "CallNonvirtualCharMethod",      // 73
    "CallNonvirtualCharMethodV",     // 74
    "CallNonvirtualCharMethodA",     // 75
    "CallNonvirtualShortMethod",     // 76
    "CallNonvirtualShortMethodV",    // 77
    "CallNonvirtualShortMethodA",    // 78
    "CallNonvirtualIntMethod",       // 79
    "CallNonvirtualIntMethodV",      // 80
    "CallNonvirtualIntMethodA",      // 81
    "CallNonvirtualLongMethod",      // 82
    "CallNonvirtualLongMethodV",     // 83
    "CallNonvirtualLongMethodA",     // 84
    "CallNonvirtualFloatMethod",     // 85
    "CallNonvirtualFloatMethodV",    // 86
    "CallNonvirtualFloatMethodA",    // 87
    "CallNonvirtualDoubleMethod",    // 88
    "CallNonvirtualDoubleMethodV",   // 89
    "CallNonvirtualDoubleMethodA",   // 90
    "CallNonvirtualVoidMethod",      // 91
    "CallNonvirtualVoidMethodV",     // 92
    "CallNonvirtualVoidMethodA",     // 93
    "GetFieldID",                    // 94
    "GetObjectField",                // 95
    "GetBooleanField",               // 96
    "GetByteField",                  // 97
    "GetCharField",                  // 98
    "GetShortField",                 // 99
    "GetIntField",                   // 100
    "GetLongField",                  // 101
    "GetFloatField",                 // 102
    "GetDoubleField",                // 103
    "SetObjectField",                // 104
    "SetBooleanField",               // 105
    "SetByteField",                  // 106
    "SetCharField",                  // 107
    "SetShortField",                 // 108
    "SetIntField",                   // 109
    "SetLongField",                  // 110
    "SetFloatField",                 // 111
    "SetDoubleField",                // 112
    "GetStaticMethodID",             // 113
    "CallStaticObjectMethod",        // 114
    "CallStaticObjectMethodV",       // 115
    "CallStaticObjectMethodA",       // 116
    "CallStaticBooleanMethod",       // 117
    "CallStaticBooleanMethodV",      // 118
    "CallStaticBooleanMethodA",      // 119
    "CallStaticByteMethod",          // 120
    "CallStaticByteMethodV",         // 121
    "CallStaticByteMethodA",         // 122
    "CallStaticCharMethod",          // 123
    "CallStaticCharMethodV",         // 124
    "CallStaticCharMethodA",         // 125
    "CallStaticShortMethod",         // 126
    "CallStaticShortMethodV",        // 127
    "CallStaticShortMethodA",        // 128
    "CallStaticIntMethod",           // 129
    "CallStaticIntMethodV",          // 130
    "CallStaticIntMethodA",          // 131
    "CallStaticLongMethod",          // 132
    "CallStaticLongMethodV",         // 133
    "CallStaticLongMethodA",         // 134
    "CallStaticFloatMethod",         // 135
    "CallStaticFloatMethodV",        // 136
    "CallStaticFloatMethodA",        // 137
    "CallStaticDoubleMethod",        // 138
    "CallStaticDoubleMethodV",       // 139
    "CallStaticDoubleMethodA",       // 140
    "CallStaticVoidMethod",          // 141
    "CallStaticVoidMethodV",         // 142
    "CallStaticVoidMethodA",         // 143
    "GetStaticFieldID",              // 144
    "GetStaticObjectField",          // 145
    "GetStaticBooleanField",         // 146
    "GetStaticByteField",            // 147
    "GetStaticCharField",            // 148
    "GetStaticShortField",           // 149
    "GetStaticIntField",             // 150
    "GetStaticLongField",            // 151
    "GetStaticFloatField",           // 152
    "GetStaticDoubleField",          // 153
    "SetStaticObjectField",          // 154
    "SetStaticBooleanField",         // 155
    "SetStaticByteField",            // 156
    "SetStaticCharField",            // 157
    "SetStaticShortField",           // 158
    "SetStaticIntField",             // 159
    "SetStaticLongField",            // 160
    "SetStaticFloatField",           // 161
    "SetStaticDoubleField",          // 162
    "NewString",                     // 163
    "GetStringLength",               // 164
    "GetStringChars",                // 165
    "ReleaseStringChars",            // 166
    "NewStringUTF",                  // 167
    "GetStringUTFLength",            // 168
    "GetStringUTFChars",             // 169
    "ReleaseStringUTFChars",         // 170
    "GetArrayLength",                // 171
    "NewObjectArray",                // 172
    "GetObjectArrayElement",         // 173
    "SetObjectArrayElement",         // 174
    "NewBooleanArray",               // 175
    "NewByteArray",                  // 176
    "NewCharArray",                  // 177
    "NewShortArray",                 // 178
    "NewIntArray",                   // 179
    "NewLongArray",                  // 180
    "NewFloatArray",                 // 181
    "NewDoubleArray",                // 182
    "GetBooleanArrayElements",       // 183
    "GetByteArrayElements",          // 184
    "GetCharArrayElements",          // 185
    "GetShortArrayElements",         // 186
    "GetIntArrayElements",           // 187
    "GetLongArrayElements",          // 188
    "GetFloatArrayElements",         // 189
    "GetDoubleArrayElements",        // 190
    "ReleaseBooleanArrayElements",   // 191
    "ReleaseByteArrayElements",      // 192
    "ReleaseCharArrayElements",      // 193
    "ReleaseShortArrayElements",     // 194
    "ReleaseIntArrayElements",       // 195
    "ReleaseLongArrayElements",      // 196
    "ReleaseFloatArrayElements",     // 197
    "ReleaseDoubleArrayElements",    // 198
    "GetBooleanArrayRegion",         // 199
    "GetByteArrayRegion",            // 200
    "GetCharArrayRegion",            // 201
    "GetShortArrayRegion",           // 202
    "GetIntArrayRegion",             // 203
    "GetLongArrayRegion",            // 204
    "GetFloatArrayRegion",           // 205
    "GetDoubleArrayRegion",          // 206
    "SetBooleanArrayRegion",         // 207
    "SetByteArrayRegion",            // 208
    "SetCharArrayRegion",            // 209
    "SetShortArrayRegion",           // 210
    "SetIntArrayRegion",             // 211
    "SetLongArrayRegion",            // 212
    "SetFloatArrayRegion",           // 213
    "SetDoubleArrayRegion",          // 214
    "RegisterNatives",               // 215
    "UnregisterNatives",             // 216
    "MonitorEnter",                  // 217
    "MonitorExit",                   // 218
    "GetJavaVM",                     // 219
    "GetStringRegion",               // 220
    "GetStringUTFRegion",            // 221
    "GetPrimitiveArrayCritical",     // 222
    "ReleasePrimitiveArrayCritical", // 223
    "GetStringCritical",             // 224
    "ReleaseStringCritical",         // 225
    "NewWeakGlobalRef",              // 226
    "DeleteWeakGlobalRef",           // 227
    "ExceptionCheck",                // 228
    "NewDirectByteBuffer",           // 229
    "GetDirectBufferAddress",        // 230
    "GetDirectBufferCapacity",       // 231
    "GetObjectRefType",              // 232
    "GetModule",                     // 233
    "IsVirtualThread",               // 234
    "GetStringUTFLengthAsLong",      // 235
    "HasIdentity",                   // 236
];

/// Index of a JNI function by name (for tests).
pub fn jni_index(name: &str) -> Option<usize> {
    JNI_FUNC_NAMES.iter().position(|&n| n == name)
}

/// Suggest `--args` template tokens for a JNI method signature, e.g.
/// `(ILjava/lang/String;[B)Z` -> `["int:0", "str:\"\"", "bytes:"]`.
/// Object types other than String become `obj:<class>` (needs `--jni`).
pub fn suggest_args_for_sig(sig: &str) -> Vec<String> {
    let chars: Vec<char> = sig.chars().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0usize;
    if i < chars.len() && chars[i] == '(' {
        i += 1;
    } else {
        return out;
    }
    fn skip_object(chars: &[char], i: &mut usize) -> String {
        // chars[*i] == 'L'; collect until ';'
        let start = *i + 1;
        let mut j = start;
        while j < chars.len() && chars[j] != ';' {
            j += 1;
        }
        let cls: String = chars[start..j].iter().collect();
        *i = if j < chars.len() { j + 1 } else { j };
        cls
    }
    while i < chars.len() && chars[i] != ')' {
        match chars[i] {
            '[' => {
                i += 1;
                while i < chars.len() && chars[i] == '[' {
                    i += 1;
                }
                if i < chars.len() && chars[i] == 'L' {
                    let _ = skip_object(&chars, &mut i);
                } else if i < chars.len() {
                    i += 1;
                }
                out.push("bytes:".to_string());
            }
            'L' => {
                let cls = skip_object(&chars, &mut i);
                if cls == "java/lang/String" {
                    out.push("str:\"\"".to_string());
                } else {
                    out.push(format!("obj:{cls}"));
                }
            }
            'Z' => {
                out.push("bool:false".to_string());
                i += 1;
            }
            'B' | 'C' | 'S' | 'I' | 'J' => {
                out.push("int:0".to_string());
                i += 1;
            }
            'F' => {
                out.push("float:0".to_string());
                i += 1;
            }
            'D' => {
                out.push("double:0".to_string());
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }
    out
}

/// Parameter type descriptors of a method signature, in order, e.g.
/// `(JLjava/lang/String;[BI)V` -> `["J", "Ljava/lang/String;", "[B", "I"]`.
pub fn sig_param_types(sig: &str) -> Vec<String> {
    let chars: Vec<char> = sig.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    if i < chars.len() && chars[i] == '(' {
        i += 1;
    } else {
        return out;
    }
    while i < chars.len() && chars[i] != ')' {
        let start = i;
        match chars[i] {
            '[' => {
                while i < chars.len() && chars[i] == '[' {
                    i += 1;
                }
                if i < chars.len() && chars[i] == 'L' {
                    while i < chars.len() && chars[i] != ';' {
                        i += 1;
                    }
                    if i < chars.len() {
                        i += 1;
                    }
                } else if i < chars.len() {
                    i += 1;
                }
            }
            'L' => {
                while i < chars.len() && chars[i] != ';' {
                    i += 1;
                }
                if i < chars.len() {
                    i += 1;
                }
            }
            _ => {
                i += 1;
            }
        }
        out.push(chars[start..i].iter().collect());
    }
    out
}

/// Render suggested args as repeated `--args` CLI tokens.
pub fn suggest_args_cli(sig: &str) -> String {
    suggest_args_for_sig(sig)
        .iter()
        .map(|t| format!("--args {t}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A mocked Java value behind an opaque handle.
#[derive(Debug, Clone)]
pub enum JniValue {
    String(String),
    /// Primitive array as raw little-endian element bytes (+ element size),
    /// covering boolean/byte/char/short/int/long/float/double arrays.
    Array {
        elem_size: usize,
        data: Vec<u8>,
    },
    ObjectArray(Vec<u64>),
    Class(String),
    Object(String),
    Method {
        class: String,
        name: String,
        sig: String,
        is_static: bool,
    },
    Field {
        class: String,
        name: String,
        sig: String,
        is_static: bool,
    },
    Throwable(String),
    DirectBuffer {
        addr: u64,
        cap: u64,
    },
}

impl JniValue {
    /// Approximate Java class name for `GetObjectClass`.
    pub fn class_name(&self) -> String {
        match self {
            JniValue::String(_) => "java/lang/String".into(),
            JniValue::Array { .. } => "[B".into(),
            JniValue::ObjectArray(_) => "[Ljava/lang/Object;".into(),
            JniValue::Class(n) => n.clone(),
            JniValue::Object(n) => n.clone(),
            JniValue::Method { class, .. } => class.clone(),
            JniValue::Field { class, .. } => class.clone(),
            JniValue::Throwable(_) => "java/lang/Throwable".into(),
            JniValue::DirectBuffer { .. } => "java/nio/ByteBuffer".into(),
        }
    }

    /// Array length in elements, if this value is an array.
    pub fn array_len(&self) -> Option<usize> {
        match self {
            JniValue::Array { elem_size, data } => Some(if *elem_size == 0 {
                0
            } else {
                data.len() / elem_size
            }),
            JniValue::ObjectArray(v) => Some(v.len()),
            _ => None,
        }
    }
}

/// One registered native discovered via `RegisterNatives`.
#[derive(Debug, Clone)]
pub struct DiscoveredNative {
    pub class: String,
    pub name: String,
    pub sig: String,
    /// Guest function pointer.
    pub addr: u64,
}

/// A configurable mock return for a Java method call.
#[derive(Debug, Clone, PartialEq)]
pub enum MockValue {
    Int(i64),
    Bool(bool),
    Str(String),
    Float(f32),
    Double(f64),
}

/// Mock return configuration (`--mock` / `--mock-json`).
///
/// Keys are tried in this order:
/// `Class#name+sig`, `Class.method(sig)`, `Class#name`, `name+sig`, `name`.
#[derive(Debug, Clone, Default)]
pub struct MockConfig {
    pub by_key: HashMap<String, MockValue>,
}

impl MockConfig {
    pub fn lookup(&self, class: &str, name: &str, sig: &str) -> Option<MockValue> {
        let candidates = [
            format!("{class}#{name}{sig}"),
            format!("{class}.{name}({sig})"),
            format!("{class}#{name}"),
            format!("{class}.{name}"),
            format!("{name}{sig}"),
            format!("{name}()"),
            name.to_string(),
        ];
        for c in &candidates {
            if let Some(v) = self.by_key.get(c) {
                return Some(v.clone());
            }
        }
        None
    }
}

/// Handle table: opaque guest handles (`0x1001`, `0x1002`, ...) -> values.
#[derive(Debug, Clone)]
pub struct JniTable {
    map: HashMap<u64, JniValue>,
    next: u64,
    /// guest buffer ptr -> owning handle (for Get*Chars/Elements releases)
    ptr_owner: HashMap<u64, u64>,
    /// Field storage: (object/class handle, field handle) -> numeric value.
    /// This is what makes nativeCreate -> SetLongField -> later GetLongField
    /// chaining work inside one emulator session.
    pub field_longs: HashMap<(u64, u64), i64>,
    /// Field storage for object-typed fields.
    pub field_objects: HashMap<(u64, u64), u64>,
}

impl Default for JniTable {
    fn default() -> Self {
        Self::new()
    }
}

impl JniTable {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            next: 0x1001,
            ptr_owner: HashMap::new(),
            field_longs: HashMap::new(),
            field_objects: HashMap::new(),
        }
    }

    pub fn insert(&mut self, v: JniValue) -> u64 {
        let h = self.next;
        self.next += 1;
        self.map.insert(h, v);
        h
    }

    pub fn get(&self, handle: u64) -> Option<&JniValue> {
        self.map.get(&handle)
    }

    pub fn get_mut(&mut self, handle: u64) -> Option<&mut JniValue> {
        self.map.get_mut(&handle)
    }

    pub fn new_string(&mut self, s: impl Into<String>) -> u64 {
        self.insert(JniValue::String(s.into()))
    }

    /// `FindClass` with interning: same name -> same handle.
    pub fn class_handle(&mut self, name: &str) -> u64 {
        for (h, v) in &self.map {
            if let JniValue::Class(n) = v {
                if n == name {
                    return *h;
                }
            }
        }
        self.insert(JniValue::Class(name.to_string()))
    }

    /// Interned method handle: same (class, name, sig, static) -> same ID,
    /// so repeated GetMethodID/GetFieldID lookups agree with field storage.
    pub fn method_handle(
        &mut self,
        class: String,
        name: String,
        sig: String,
        is_static: bool,
    ) -> u64 {
        for (h, v) in &self.map {
            if let JniValue::Method {
                class: c,
                name: n,
                sig: s,
                is_static: st,
            } = v
            {
                if *c == class && *n == name && *s == sig && *st == is_static {
                    return *h;
                }
            }
        }
        self.insert(JniValue::Method {
            class,
            name,
            sig,
            is_static,
        })
    }

    /// Interned field handle (see `method_handle`).
    pub fn field_handle(
        &mut self,
        class: String,
        name: String,
        sig: String,
        is_static: bool,
    ) -> u64 {
        for (h, v) in &self.map {
            if let JniValue::Field {
                class: c,
                name: n,
                sig: s,
                is_static: st,
            } = v
            {
                if *c == class && *n == name && *s == sig && *st == is_static {
                    return *h;
                }
            }
        }
        self.insert(JniValue::Field {
            class,
            name,
            sig,
            is_static,
        })
    }

    pub fn class_name_of(&self, handle: u64) -> Option<String> {
        self.map.get(&handle).map(|v| v.class_name())
    }

    pub fn track_ptr(&mut self, ptr: u64, handle: u64) {
        self.ptr_owner.insert(ptr, handle);
    }

    pub fn owner_of_ptr(&self, ptr: u64) -> Option<u64> {
        self.ptr_owner.get(&ptr).copied()
    }

    pub fn untrack_ptr(&mut self, ptr: u64) {
        self.ptr_owner.remove(&ptr);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }
}

/// First handle handed out (also the dummy `this` when created first).
pub const FIRST_HANDLE: u64 = 0x1001;

fn regs(uc: &Unicorn<'_, ()>) -> [u64; 8] {
    let ids = [
        RegisterARM64::X0,
        RegisterARM64::X1,
        RegisterARM64::X2,
        RegisterARM64::X3,
        RegisterARM64::X4,
        RegisterARM64::X5,
        RegisterARM64::X6,
        RegisterARM64::X7,
    ];
    let mut out = [0u64; 8];
    for (i, id) in ids.iter().enumerate() {
        out[i] = uc.reg_read(*id).unwrap_or(0);
    }
    out
}

fn alloc_guest(uc: &mut Unicorn<'_, ()>, sh: &mut Shared, data: &[u8]) -> u64 {
    let size = if data.is_empty() { 16 } else { data.len() };
    let ptr = sh.heap.alloc(size, 16);
    if ptr != 0 && !data.is_empty() {
        let _ = gm_write(uc, ptr, data);
    }
    ptr
}

fn read_u64s(uc: &Unicorn<'_, ()>, addr: u64, n: usize) -> Vec<u64> {
    (0..n as u64)
        .map(|i| crate::emulator::gm_read_u64(uc, addr + i * 8))
        .collect()
}

/// Write `s` as UTF-16LE without terminator into the guest at `ptr`.
fn write_utf16(uc: &mut Unicorn<'_, ()>, ptr: u64, s: &str, max_chars: usize) {
    let units: Vec<u16> = s.encode_utf16().take(max_chars).collect();
    let mut bytes = Vec::with_capacity(units.len() * 2);
    for u in units {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    let _ = gm_write(uc, ptr, &bytes);
}

/// Interpret a `Call*Method*`/`Get*Field` function name into a result kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetKind {
    Object,
    Boolean,
    Byte,
    Char,
    Short,
    Int,
    Long,
    Float,
    Double,
    Void,
}

fn ret_kind_of(func: &str) -> RetKind {
    // Order matters: check longer tokens first.
    for (token, kind) in [
        ("Object", RetKind::Object),
        ("Boolean", RetKind::Boolean),
        ("Byte", RetKind::Byte),
        ("Char", RetKind::Char),
        ("Short", RetKind::Short),
        ("Int", RetKind::Int),
        ("Long", RetKind::Long),
        ("Float", RetKind::Float),
        ("Double", RetKind::Double),
        ("Void", RetKind::Void),
    ] {
        if func.contains(token) {
            return kind;
        }
    }
    RetKind::Void
}

/// Default (unmocked) return for a `Call*Method*`/`Get*Field` family member.
fn default_ret(uc: &mut Unicorn<'_, ()>, sh: &mut Shared, kind: RetKind, class: &str) -> u64 {
    match kind {
        RetKind::Object => sh.jni.insert(JniValue::Object(class.to_string())),
        RetKind::Boolean => 1, // solver-friendly: "no error / granted"
        RetKind::Float => {
            let _ = uc.reg_write(RegisterARM64::S0, 0);
            0
        }
        RetKind::Double => {
            let _ = uc.reg_write(RegisterARM64::D0, 0);
            0
        }
        _ => 0,
    }
}

/// Apply a configured mock (or the default) return for a Java call.
fn call_method_ret(
    uc: &mut Unicorn<'_, ()>,
    sh: &mut Shared,
    func: &str,
    class: &str,
    mname: &str,
    sig: &str,
) -> u64 {
    let kind = ret_kind_of(func);
    if let Some(mock) = sh.mock.lookup(class, mname, sig) {
        return match (kind, mock) {
            (_, MockValue::Str(s)) => sh.jni.new_string(s),
            (RetKind::Object, MockValue::Int(v)) => v as u64,
            (_, MockValue::Int(v)) => v as u64,
            (_, MockValue::Bool(b)) => u64::from(b),
            (RetKind::Float, MockValue::Float(f)) => {
                let _ = uc.reg_write(RegisterARM64::S0, f.to_bits() as u64);
                0
            }
            (RetKind::Double, MockValue::Double(d)) => {
                let _ = uc.reg_write(RegisterARM64::D0, d.to_bits());
                0
            }
            (RetKind::Float, MockValue::Double(d)) => {
                let _ = uc.reg_write(RegisterARM64::S0, (d as f32).to_bits() as u64);
                0
            }
            (RetKind::Double, MockValue::Float(f)) => {
                let _ = uc.reg_write(RegisterARM64::D0, (f as f64).to_bits());
                0
            }
            _ => 0,
        };
    }
    default_ret(uc, sh, kind, class)
}

/// Dispatch one JNI trap. Returns the value to leave in `X0`.
pub fn dispatch_jni(uc: &mut Unicorn<'_, ()>, sh: &mut Shared, name: &str) -> u64 {
    let a = regs(uc);
    let ret: u64 = match name {
        "GetVersion" => JNI_VERSION_1_6,
        "FindClass" => {
            let cname = gm_read_cstr(uc, a[1]);
            sh.jni_calls_log.push(format!("FindClass(\"{cname}\")"));
            eprintln!("[jni] FindClass(\"{cname}\")");
            sh.jni.class_handle(&cname)
        }
        "DefineClass" => {
            let cname = gm_read_cstr(uc, a[1]);
            eprintln!("[jni] DefineClass(\"{cname}\") len={}", a[4] as i32);
            sh.jni.class_handle(&cname)
        }
        "GetObjectClass" => {
            let cname = sh
                .jni
                .class_name_of(a[1])
                .unwrap_or_else(|| "java/lang/Object".into());
            sh.jni.class_handle(&cname)
        }
        "GetSuperclass" => {
            let h = sh.jni.class_handle("java/lang/Object");
            h
        }
        "IsAssignableFrom" | "IsInstanceOf" => 1,
        "IsSameObject" => u64::from(a[1] == a[2]),
        "NewGlobalRef" | "NewLocalRef" | "NewWeakGlobalRef" => a[1],
        "DeleteGlobalRef" | "DeleteLocalRef" | "DeleteWeakGlobalRef" => 0,
        "AllocObject" => {
            let cname = sh
                .jni
                .class_name_of(a[1])
                .unwrap_or_else(|| "java/lang/Object".into());
            sh.jni.insert(JniValue::Object(cname))
        }
        "NewObject" | "NewObjectV" | "NewObjectA" => {
            let cname = sh
                .jni
                .class_name_of(a[1])
                .unwrap_or_else(|| "java/lang/Object".into());
            sh.jni.insert(JniValue::Object(cname))
        }
        "GetMethodID" | "GetStaticMethodID" => {
            let is_static = name.starts_with("GetStatic");
            let cname = sh
                .jni
                .class_name_of(a[1])
                .unwrap_or_else(|| "unknown/Class".into());
            let mname = gm_read_cstr(uc, a[2]);
            let sig = gm_read_cstr(uc, a[3]);
            sh.jni_calls_log.push(format!(
                "{}({cname}#{mname} {sig})",
                if is_static {
                    "GetStaticMethodID"
                } else {
                    "GetMethodID"
                }
            ));
            eprintln!("[jni] {name}({cname}#{mname} {sig})");
            sh.jni.method_handle(cname, mname, sig, is_static)
        }
        "GetFieldID" | "GetStaticFieldID" => {
            let is_static = name.starts_with("GetStatic");
            let cname = sh
                .jni
                .class_name_of(a[1])
                .unwrap_or_else(|| "unknown/Class".into());
            let fname = gm_read_cstr(uc, a[2]);
            let sig = gm_read_cstr(uc, a[3]);
            sh.jni_calls_log
                .push(format!("{name}({cname}#{fname} {sig})"));
            eprintln!("[jni] {name}({cname}#{fname} {sig})");
            sh.jni.field_handle(cname, fname, sig, is_static)
        }
        // ---- Call*Method family (instance, static, nonvirtual; V/A/plain)
        _ if name.starts_with("Call") && name.contains("Method") => {
            let _is_static = name.contains("Static");
            let is_nonvirtual = name.contains("Nonvirtual");
            // arg layout: env, obj/clazz, [clazz,] methodID, ...
            let mid = if is_nonvirtual { a[3] } else { a[2] };
            let (class, mname, sig) = match sh.jni.get(mid).cloned() {
                Some(JniValue::Method {
                    class, name, sig, ..
                }) => (class, name, sig),
                _ => (
                    sh.jni
                        .class_name_of(a[1])
                        .unwrap_or_else(|| "java/lang/Object".into()),
                    "<unknown-method>".into(),
                    "".into(),
                ),
            };
            if sh.trace_jni {
                eprintln!("[jni] {name}({class}#{mname}{sig})");
            }
            sh.jni_calls_log
                .push(format!("{name}({class}#{mname}{sig})"));
            call_method_ret(uc, sh, name, &class, &mname, &sig)
        }
        // ---- Field access family
        _ if name.contains("Field")
            && !name.contains("GetStaticFieldID")
            && !name.contains("GetFieldID") =>
        {
            handle_field_access(uc, sh, name, &a)
        }
        "NewStringUTF" => {
            let s = gm_read_cstr(uc, a[1]);
            sh.jni.new_string(s)
        }
        "NewString" => {
            let len = a[2] as usize;
            let raw = gm_read(uc, a[1], len * 2).unwrap_or_default();
            let units: Vec<u16> = raw
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            sh.jni.new_string(String::from_utf16_lossy(&units))
        }
        "GetStringUTFLength" | "GetStringUTFLengthAsLong" => match sh.jni.get(a[1]).cloned() {
            Some(JniValue::String(s)) => s.len() as u64,
            _ => 0,
        },
        "GetStringLength" => match sh.jni.get(a[1]).cloned() {
            Some(JniValue::String(s)) => s.encode_utf16().count() as u64,
            _ => 0,
        },
        "GetStringUTFChars" => {
            let s = match sh.jni.get(a[1]).cloned() {
                Some(JniValue::String(s)) => s,
                _ => String::new(),
            };
            let mut data = s.into_bytes();
            data.push(0);
            let ptr = alloc_guest(uc, sh, &data);
            sh.jni.track_ptr(ptr, a[1]);
            if a[2] != 0 {
                let _ = gm_write(uc, a[2], &[1]);
            }
            ptr
        }
        "GetStringChars" | "GetStringCritical" => {
            let s = match sh.jni.get(a[1]).cloned() {
                Some(JniValue::String(s)) => s,
                _ => String::new(),
            };
            let units: Vec<u16> = s.encode_utf16().collect();
            let mut data = Vec::with_capacity(units.len() * 2 + 2);
            for u in &units {
                data.extend_from_slice(&u.to_le_bytes());
            }
            data.extend_from_slice(&0u16.to_le_bytes());
            let ptr = alloc_guest(uc, sh, &data);
            sh.jni.track_ptr(ptr, a[1]);
            if a[2] != 0 {
                let _ = gm_write(uc, a[2], &[1]);
            }
            ptr
        }
        "ReleaseStringUTFChars" | "ReleaseStringChars" | "ReleaseStringCritical" => {
            sh.jni.untrack_ptr(a[2]);
            sh.heap.free(a[2]);
            0
        }
        "GetStringRegion" => {
            let s = match sh.jni.get(a[1]).cloned() {
                Some(JniValue::String(s)) => s,
                _ => String::new(),
            };
            let start = a[2] as usize;
            let len = a[3] as usize;
            let units: Vec<u16> = s.encode_utf16().skip(start).take(len).collect();
            let slice = String::from_utf16_lossy(&units);
            write_utf16(uc, a[4], &slice, len);
            0
        }
        "GetStringUTFRegion" => {
            let s = match sh.jni.get(a[1]).cloned() {
                Some(JniValue::String(s)) => s,
                _ => String::new(),
            };
            let start = a[2] as usize;
            let len = a[3] as usize;
            let slice: String = s.chars().skip(start).take(len).collect();
            let _ = gm_write(uc, a[4], slice.as_bytes());
            0
        }
        "GetArrayLength" => match sh.jni.get(a[1]).cloned() {
            Some(v) => v.array_len().unwrap_or(0) as u64,
            None => 0,
        },
        "NewObjectArray" => {
            let len = a[1] as usize;
            let init = a[3];
            sh.jni.insert(JniValue::ObjectArray(vec![init; len]))
        }
        "GetObjectArrayElement" => match sh.jni.get(a[1]).cloned() {
            Some(JniValue::ObjectArray(v)) => v.get(a[2] as usize).copied().unwrap_or(0),
            _ => 0,
        },
        "SetObjectArrayElement" => {
            if let Some(JniValue::ObjectArray(v)) = sh.jni.get_mut(a[1]) {
                if let Some(slot) = v.get_mut(a[2] as usize) {
                    *slot = a[3];
                }
            }
            0
        }
        // Primitive array constructors: a[1] = length (elements)
        "NewBooleanArray" => new_prim_array(sh, 1, a[1] as usize),
        "NewByteArray" => new_prim_array(sh, 1, a[1] as usize),
        "NewCharArray" => new_prim_array(sh, 2, a[1] as usize),
        "NewShortArray" => new_prim_array(sh, 2, a[1] as usize),
        "NewIntArray" => new_prim_array(sh, 4, a[1] as usize),
        "NewLongArray" => new_prim_array(sh, 8, a[1] as usize),
        "NewFloatArray" => new_prim_array(sh, 4, a[1] as usize),
        "NewDoubleArray" => new_prim_array(sh, 8, a[1] as usize),
        // Get*ArrayElements / critical: return a writable copy buffer.
        _ if (name.starts_with("Get") && name.contains("ArrayElements"))
            || name == "GetPrimitiveArrayCritical" =>
        {
            let data = match sh.jni.get(a[1]).cloned() {
                Some(JniValue::Array { data, .. }) => data,
                _ => Vec::new(),
            };
            let ptr = alloc_guest(uc, sh, &data);
            sh.jni.track_ptr(ptr, a[1]);
            if a[2] != 0 && !name.contains("Critical") {
                let _ = gm_write(uc, a[2], &[1]);
            }
            ptr
        }
        // Release*ArrayElements / critical: copy back unless mode == JNI_ABORT(2).
        _ if name.starts_with("Release") && name.contains("Array") => {
            let (handle, ptr, mode) = if name.contains("Critical") {
                (a[1], a[2], a[3] as i32)
            } else {
                (a[1], a[2], a[3] as i32)
            };
            if mode != 2 {
                let data_len = match sh.jni.get(handle).cloned() {
                    Some(JniValue::Array { data, .. }) => data.len(),
                    _ => 0,
                };
                if data_len > 0 {
                    if let Ok(bytes) = gm_read(uc, ptr, data_len) {
                        if let Some(JniValue::Array { data, .. }) = sh.jni.get_mut(handle) {
                            *data = bytes;
                        }
                    }
                }
            }
            sh.jni.untrack_ptr(ptr);
            sh.heap.free(ptr);
            0
        }
        // Get*ArrayRegion(env, arr, start, len, buf)
        _ if name.contains("ArrayRegion") && name.starts_with("Get") => {
            let (elem, start, len, buf) = array_region_params(name, &a);
            let _ = elem;
            let data = match sh.jni.get(a[1]).cloned() {
                Some(JniValue::Array { data, .. }) => data,
                _ => Vec::new(),
            };
            let from = start.min(data.len());
            let to = (start + len).min(data.len());
            if to > from {
                let _ = gm_write(uc, buf, &data[from..to]);
            }
            0
        }
        // Set*ArrayRegion(env, arr, start, len, buf)
        _ if name.contains("ArrayRegion") && name.starts_with("Set") => {
            let (_elem, start, len, buf) = array_region_params(name, &a);
            if let Ok(bytes) = gm_read(uc, buf, len) {
                if let Some(JniValue::Array { data, .. }) = sh.jni.get_mut(a[1]) {
                    let to = (start + len).min(data.len());
                    if to > start && bytes.len() >= to - start {
                        data[start..to].copy_from_slice(&bytes[..to - start]);
                    }
                }
            }
            0
        }
        "RegisterNatives" => {
            let class = sh
                .jni
                .class_name_of(a[1])
                .unwrap_or_else(|| "unknown/Class".into());
            let methods_ptr = a[2];
            let count = a[3] as i32;
            if count < 0 || count > 4096 {
                eprintln!("[jni] RegisterNatives(bad count={count})");
                return u64::MAX;
            }
            for i in 0..count as u64 {
                let entry = methods_ptr + i * 24;
                let fields = read_u64s(uc, entry, 3);
                let mname = gm_read_cstr(uc, fields[0]);
                let sig = gm_read_cstr(uc, fields[1]);
                let fptr = fields[2];
                eprintln!(
                    "[jni] RegisterNatives class={class} name={} sig={} fn={:#x}",
                    mname, sig, fptr
                );
                sh.jni_calls_log
                    .push(format!("RegisterNatives({class}#{mname}{sig} @ {fptr:#x})"));
                sh.discovered_natives.push(DiscoveredNative {
                    class: class.clone(),
                    name: mname,
                    sig,
                    addr: fptr,
                });
            }
            0
        }
        "UnregisterNatives" => 0,
        "MonitorEnter" | "MonitorExit" => 0,
        "GetJavaVM" => {
            if a[1] != 0 {
                let _ = gm_write(uc, a[1], &sh.java_vm_addr.to_le_bytes());
            }
            JNI_OK
        }
        "PushLocalFrame" | "EnsureLocalCapacity" => 0,
        "PopLocalFrame" => a[1],
        "ExceptionCheck" => u64::from(sh.exception_pending),
        "ExceptionOccurred" => {
            if sh.exception_pending {
                sh.jni
                    .insert(JniValue::Throwable("java/lang/Exception".into()))
            } else {
                0
            }
        }
        "ExceptionDescribe" | "ExceptionClear" => {
            sh.exception_pending = false;
            0
        }
        "Throw" => {
            sh.exception_pending = true;
            if sh.trace_jni {
                eprintln!("[jni] Throw(handle={:#x})", a[1]);
            }
            0
        }
        "ThrowNew" => {
            let msg = gm_read_cstr(uc, a[2]);
            eprintln!("[jni] ThrowNew(\"{msg}\")");
            sh.exception_pending = true;
            0
        }
        "FatalError" => {
            let msg = gm_read_cstr(uc, a[1]);
            eprintln!("[jni] FatalError(\"{msg}\") — stopping emulation");
            sh.stop_requested = true;
            sh.stopped_reason = Some(format!("JNI FatalError: {msg}"));
            let stop_addr = STOP_ADDR;
            let _ = uc.reg_write(RegisterARM64::X30, stop_addr);
            let _ = uc.reg_write(RegisterARM64::PC, stop_addr);
            0
        }
        "NewDirectByteBuffer" => sh.jni.insert(JniValue::DirectBuffer {
            addr: a[1],
            cap: a[2],
        }),
        "GetDirectBufferAddress" => match sh.jni.get(a[1]).cloned() {
            Some(JniValue::DirectBuffer { addr, .. }) => addr,
            _ => 0,
        },
        "GetDirectBufferCapacity" => match sh.jni.get(a[1]).cloned() {
            Some(JniValue::DirectBuffer { cap, .. }) => cap,
            _ => 0,
        },
        "GetObjectRefType" => 1, // JNILocalRefType
        "GetModule" => sh.jni.insert(JniValue::Object("java.base".into())),
        "IsVirtualThread" | "HasIdentity" => 0,
        "FromReflectedMethod" | "ToReflectedMethod" | "ToReflectedField" => sh
            .jni
            .insert(JniValue::Object("java/lang/reflect/Method".into())),
        "FromReflectedField" => sh
            .jni
            .insert(JniValue::Object("java/lang/reflect/Field".into())),
        _ => {
            // Every other slot (reserved, future, …): solver-friendly no-op.
            if sh.trace_jni {
                eprintln!("[jni] {name}(unimplemented slot) -> 0");
            }
            0
        }
    };
    // Generic trace line, skipped for the functions that already log a
    // detailed intelligence line above (FindClass, Get*ID, RegisterNatives…).
    let already_logged = matches!(
        name,
        "FindClass"
            | "DefineClass"
            | "GetMethodID"
            | "GetStaticMethodID"
            | "GetFieldID"
            | "GetStaticFieldID"
            | "RegisterNatives"
            | "ThrowNew"
    );
    if sh.trace_jni && !name.starts_with("Call") && !already_logged {
        eprintln!(
            "[jni] {name}(x1={:#x} x2={:#x} x3={:#x}) -> {ret:#x}",
            a[1], a[2], a[3]
        );
    }
    ret
}

fn new_prim_array(sh: &mut Shared, elem_size: usize, len: usize) -> u64 {
    // Cap absurd lengths so a garbage length cannot OOM the host process.
    let len = len.min(64 * 1024 * 1024 / elem_size.max(1));
    sh.jni.insert(JniValue::Array {
        elem_size,
        data: vec![0u8; len * elem_size],
    })
}

fn array_elem_size(name: &str) -> usize {
    if name.contains("Boolean") || name.contains("Byte") {
        1
    } else if name.contains("Char") || name.contains("Short") {
        2
    } else if name.contains("Int") || name.contains("Float") {
        4
    } else {
        8
    }
}

fn array_region_params(name: &str, a: &[u64; 8]) -> (usize, usize, usize, u64) {
    let elem = array_elem_size(name);
    (elem, a[2] as usize * elem, a[3] as usize * elem, a[4])
}

fn handle_field_access(uc: &mut Unicorn<'_, ()>, sh: &mut Shared, name: &str, a: &[u64; 8]) -> u64 {
    let is_setter = name.starts_with("Set");
    let (class, fname, sig) = match sh.jni.get(a[2]).cloned() {
        Some(JniValue::Field {
            class, name, sig, ..
        }) => (class, name, sig),
        _ => (
            "java/lang/Object".into(),
            "<unknown-field>".into(),
            "".into(),
        ),
    };
    if sh.trace_jni {
        eprintln!("[jni] {name}({class}#{fname}{sig})");
    }
    let kind = ret_kind_of(name);
    if is_setter {
        if kind == RetKind::Object {
            sh.jni.field_objects.insert((a[1], a[2]), a[3]);
        } else {
            let val: i64 = match kind {
                RetKind::Float => uc.reg_read(RegisterARM64::S0).unwrap_or(0) as i32 as i64,
                RetKind::Double => uc.reg_read(RegisterARM64::D0).unwrap_or(0) as i64,
                _ => a[3] as i64,
            };
            sh.jni.field_longs.insert((a[1], a[2]), val);
        }
        return 0;
    }
    // Stored field value wins (real JNI semantics — this is what makes
    // nativeCreate -> SetLongField -> later GetLongField chains work).
    if kind == RetKind::Object {
        if let Some(v) = sh.jni.field_objects.get(&(a[1], a[2])).copied() {
            return v;
        }
    } else if let Some(v) = sh.jni.field_longs.get(&(a[1], a[2])).copied() {
        return match kind {
            RetKind::Float => {
                let _ = uc.reg_write(RegisterARM64::S0, (v as u32) as u64);
                0
            }
            RetKind::Double => {
                let _ = uc.reg_write(RegisterARM64::D0, v as u64);
                0
            }
            _ => v as u64,
        };
    }
    // Configured mock (same --mock keyspace as methods) wins over defaults.
    if let Some(mock) = sh.mock.lookup(&class, &fname, &sig) {
        return match (kind, mock) {
            (RetKind::Object, MockValue::Str(s)) => sh.jni.new_string(s),
            (_, MockValue::Str(s)) => sh.jni.new_string(s),
            (_, MockValue::Int(v)) => v as u64,
            (_, MockValue::Bool(b)) => u64::from(b),
            (RetKind::Float, MockValue::Double(d)) => {
                let _ = uc.reg_write(RegisterARM64::S0, (d as f32).to_bits() as u64);
                0
            }
            (RetKind::Double, MockValue::Float(f)) => {
                let _ = uc.reg_write(RegisterARM64::D0, (f as f64).to_bits());
                0
            }
            (RetKind::Float, MockValue::Float(f)) => {
                let _ = uc.reg_write(RegisterARM64::S0, f.to_bits() as u64);
                0
            }
            (RetKind::Double, MockValue::Double(d)) => {
                let _ = uc.reg_write(RegisterARM64::D0, d.to_bits());
                0
            }
            _ => 0,
        };
    }
    // Getter defaults: object fields get a fresh empty String so native code
    // that immediately reads it does not deref NULL.
    match kind {
        RetKind::Object => sh.jni.new_string(""),
        RetKind::Boolean => 0,
        RetKind::Float => {
            let _ = uc.reg_write(RegisterARM64::S0, 0);
            0
        }
        RetKind::Double => {
            let _ = uc.reg_write(RegisterARM64::D0, 0);
            0
        }
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jni_table_key_indices() {
        assert_eq!(JNI_FUNC_NAMES.len(), 237);
        assert_eq!(jni_index("FindClass"), Some(6));
        assert_eq!(jni_index("GetMethodID"), Some(33));
        assert_eq!(jni_index("GetFieldID"), Some(94));
        assert_eq!(jni_index("GetStaticMethodID"), Some(113));
        assert_eq!(jni_index("GetStaticFieldID"), Some(144));
        assert_eq!(jni_index("NewStringUTF"), Some(167));
        assert_eq!(jni_index("GetStringUTFLength"), Some(168));
        assert_eq!(jni_index("GetStringUTFChars"), Some(169));
        assert_eq!(jni_index("ReleaseStringUTFChars"), Some(170));
        assert_eq!(jni_index("GetArrayLength"), Some(171));
        assert_eq!(jni_index("NewByteArray"), Some(176));
        assert_eq!(jni_index("GetByteArrayElements"), Some(184));
        assert_eq!(jni_index("ReleaseByteArrayElements"), Some(192));
        assert_eq!(jni_index("GetByteArrayRegion"), Some(200));
        assert_eq!(jni_index("SetByteArrayRegion"), Some(208));
        assert_eq!(jni_index("RegisterNatives"), Some(215));
        assert_eq!(jni_index("GetJavaVM"), Some(219));
        assert_eq!(jni_index("GetObjectRefType"), Some(232));
    }

    #[test]
    fn handle_table_basics() {
        let mut t = JniTable::new();
        let h1 = t.new_string("hello");
        let h2 = t.class_handle("com/example/Foo");
        let h3 = t.class_handle("com/example/Foo");
        assert_eq!(h1, FIRST_HANDLE);
        assert_eq!(h2, h3, "classes are interned");
        assert!(matches!(t.get(h1), Some(JniValue::String(s)) if s=="hello"));
        t.track_ptr(0x5000, h1);
        assert_eq!(t.owner_of_ptr(0x5000), Some(h1));
        t.untrack_ptr(0x5000);
        assert_eq!(t.owner_of_ptr(0x5000), None);
    }

    #[test]
    fn method_field_interning() {
        let mut t = JniTable::new();
        let m1 = t.method_handle("com/x/Foo".into(), "bar".into(), "()V".into(), false);
        let m2 = t.method_handle("com/x/Foo".into(), "bar".into(), "()V".into(), false);
        let m3 = t.method_handle("com/x/Foo".into(), "bar".into(), "()I".into(), false);
        assert_eq!(m1, m2);
        assert_ne!(m1, m3);
        let f1 = t.field_handle("com/x/Foo".into(), "mPtr".into(), "J".into(), false);
        let f2 = t.field_handle("com/x/Foo".into(), "mPtr".into(), "J".into(), false);
        assert_eq!(f1, f2);
        // Field storage keyed by (object, field).
        t.field_longs.insert((0x1001, f1), 0x1122_3344);
        assert_eq!(t.field_longs.get(&(0x1001, f1)), Some(&0x1122_3344));
    }

    #[test]
    fn mock_lookup_order() {
        let mut m = MockConfig::default();
        m.by_key.insert("getCount()I".into(), MockValue::Int(7));
        m.by_key.insert(
            "com/x/Foo#name()Ljava/lang/String;".into(),
            MockValue::Str("x".into()),
        );
        assert_eq!(
            m.lookup("any/Cls", "getCount", "()I"),
            Some(MockValue::Int(7))
        );
        assert_eq!(
            m.lookup("com/x/Foo", "name", "()Ljava/lang/String;"),
            Some(MockValue::Str("x".into()))
        );
        assert_eq!(m.lookup("com/x/Foo", "missing", "()V"), None);
    }

    #[test]
    fn sig_suggestions() {
        assert_eq!(suggest_args_for_sig("(II)I"), vec!["int:0", "int:0"]);
        assert_eq!(suggest_args_for_sig("()V"), Vec::<String>::new());
        assert_eq!(
            suggest_args_for_sig("(Ljava/lang/String;[BI)J"),
            vec!["str:\"\"", "bytes:", "int:0"]
        );
        assert_eq!(suggest_args_for_sig("([BB)V"), vec!["bytes:", "int:0"]);
        assert_eq!(
            suggest_args_for_sig("(ZFDLjava/lang/Object;)V"),
            vec!["bool:false", "float:0", "double:0", "obj:java/lang/Object"]
        );
        assert_eq!(suggest_args_cli("(I)I"), "--args int:0");
        assert_eq!(
            sig_param_types("(JLjava/lang/String;[BI)V"),
            vec!["J", "Ljava/lang/String;", "[B", "I"]
        );
        assert_eq!(sig_param_types("()V"), Vec::<String>::new());
        assert_eq!(sig_param_types("(JJ[Ljava/lang/String;)V").len(), 3);
    }

    #[test]
    fn ret_kind_classification() {
        assert_eq!(ret_kind_of("CallObjectMethodV"), RetKind::Object);
        assert_eq!(ret_kind_of("CallStaticBooleanMethodA"), RetKind::Boolean);
        assert_eq!(ret_kind_of("GetLongField"), RetKind::Long);
        assert_eq!(ret_kind_of("CallVoidMethod"), RetKind::Void);
    }
}
