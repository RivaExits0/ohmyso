/*
 * Synthetic Android-style AArch64 test library for ohmyso.
 * Built with: aarch64-linux-gnu-gcc -shared -fPIC -nostdlib \
 *   -fno-stack-protector -fno-builtin -o libtest.so testlib.c
 *
 * No JDK headers: JNIEnv is reached through the function-pointer table by
 * index (NewStringUTF=167, GetStringUTFChars=169, GetArrayLength=171,
 * GetByteArrayRegion=200, RegisterNatives=215, FindClass=6).
 */
#include <stddef.h>
#include <stdint.h>

extern unsigned long __system_property_get(const char *name, char *value);
extern int __cxa_guard_acquire(unsigned long *guard);
extern void __cxa_guard_release(unsigned long *guard);
extern void *malloc(size_t size);
extern void free(void *ptr);
extern unsigned long strlen(const char *s);
extern char *strcpy(char *dst, const char *src);

typedef struct JNIEnv_ JNIEnv;
typedef void *jobject;
typedef void *jstring;
typedef void *jclass;
typedef void *jbyteArray;
typedef int jsize;

typedef void *(*generic_t)(void *, void *, void *, void *, void *);
typedef long (*get_env_t)(void *, void **, long);

/* env is JNIEnv*: *env -> JNINativeInterface table (array of fn pointers). */
static void *jni_call(JNIEnv *env, int idx, void *a1, void *a2, void *a3,
                      void *a4) {
    void **tbl = *(void ***)env;
    generic_t f = (generic_t)tbl[idx];
    return f(env, a1, a2, a3, a4);
}

/* ---------------- pure functions ---------------- */

__attribute__((visibility("default"))) int add_ints(int a, int b) {
    return a + b;
}

/* 10 pointer-sized args: last two travel on the stack (AAPCS64). */
__attribute__((visibility("default"))) long sum10l(long a, long b, long c,
                                                  long d, long e, long f,
                                                  long g, long h, long i,
                                                  long j) {
    return a + b + c + d + e + f + g + h + i + j;
}

__attribute__((visibility("default"))) void xor_buf(unsigned char *buf,
                                                    unsigned long len,
                                                    unsigned char key) {
    for (unsigned long i = 0; i < len; i++) {
        buf[i] = (unsigned char)(buf[i] ^ key);
    }
}

__attribute__((visibility("default"))) int malloc_copy_len(const char *s) {
    unsigned long n = strlen(s);
    char *p = (char *)malloc(n + 1);
    if (!p) return -1;
    strcpy(p, s);
    int m = (int)strlen(p);
    free(p);
    return m;
}

/* ---------------- .init_array ---------------- */

static int init_flag = 0;

__attribute__((constructor)) static void testlib_init(void) {
    init_flag = 0x1234;
}

__attribute__((visibility("default"))) int get_init_flag(void) {
    return init_flag;
}

/* ---------------- JNI-facing functions ---------------- */

__attribute__((visibility("default"))) jstring jni_make_string(JNIEnv *env,
                                                               jobject thiz) {
    (void)thiz;
    /* NewStringUTF = slot 167 */
    return (jstring)jni_call(env, 167, (void *)"hello-ohmyso", 0, 0, 0);
}

__attribute__((visibility("default"))) const char *jni_read_string(
    JNIEnv *env, jobject thiz, jstring s) {
    (void)thiz;
    /* GetStringUTFChars = slot 169 (isCopy = NULL) */
    return (const char *)jni_call(env, 169, (void *)s, 0, 0, 0);
}

__attribute__((visibility("default"))) int jni_string_len(JNIEnv *env,
                                                          jobject thiz,
                                                          jstring s) {
    (void)thiz;
    /* GetStringUTFLength = slot 168 */
    return (int)(long)jni_call(env, 168, (void *)s, 0, 0, 0);
}

__attribute__((visibility("default"))) int jni_sum_bytes(JNIEnv *env,
                                                         jobject thiz,
                                                         jbyteArray arr) {
    (void)thiz;
    /* GetArrayLength = slot 171 */
    jsize n = (jsize)(long)jni_call(env, 171, (void *)arr, 0, 0, 0);
    unsigned char buf[32];
    if (n > 32) n = 32;
    /* GetByteArrayRegion = slot 200: (env, arr, start, len, buf) */
    jni_call(env, 200, (void *)arr, (void *)(long)0, (void *)(long)n,
             (void *)buf);
    int sum = 0;
    for (jsize i = 0; i < n; i++) sum += buf[i];
    return sum;
}

/* ---------------- system property / data-decrypt probes ---------------- */

__attribute__((visibility("default"))) int prop_len(const char *name) {
    char buf[92];
    unsigned long n = __system_property_get(name, buf);
    return (int)n;
}

__attribute__((visibility("default"))) int is_qemu_prop(void) {
    return prop_len("ro.kernel.qemu") > 0 ? 1 : 0;
}

__attribute__((visibility("default"))) int prop_sdk(void) {
    char buf[92];
    __system_property_get("ro.build.version.sdk", buf);
    return (buf[0] - '0') * 10 + (buf[1] - '0');
}

static unsigned char secret_data[8] = {'E', 'N', 'C', 'R', 'Y', 'P', 'T', '!'};

__attribute__((visibility("default"))) unsigned char *get_secret(void) {
    return secret_data;
}

__attribute__((visibility("default"))) void xor_secret(unsigned char key) {
    for (int i = 0; i < 8; i++) secret_data[i] = (unsigned char)(secret_data[i] ^ key);
}

static unsigned long guard_word = 0;
static int guarded_data = 0;

__attribute__((visibility("default"))) int guarded_init_once(void) {
    if (__cxa_guard_acquire(&guard_word)) {
        guarded_data = 1234;
        __cxa_guard_release(&guard_word);
    }
    return guarded_data;
}

extern void *_Znwm(unsigned long size);
extern void _ZdlPv(void *ptr);

__attribute__((visibility("default"))) int cpp_alloc_roundtrip(void) {
    long *p = (long *)_Znwm(8);
    if (!p) return -1;
    *p = 4242;
    long v = *p;
    _ZdlPv(p);
    return (int)v;
}

/* JNI field storage: GetObjectClass=31, GetFieldID=94, GetLongField=101,
 * SetLongField=110. This mirrors the nativeCreate -> mNativePtr pattern
 * real Android libraries use to chain calls. */
__attribute__((visibility("default"))) void jni_set_native_ptr(JNIEnv *env,
                                                              jobject thiz,
                                                              long v) {
    void *cls = jni_call(env, 31, (void *)thiz, 0, 0, 0);
    void *fid = jni_call(env, 94, cls, (void *)"mNativePtr", (void *)"J", 0);
    jni_call(env, 110, (void *)thiz, fid, (void *)v, 0);
}

__attribute__((visibility("default"))) long jni_read_native_ptr(JNIEnv *env,
                                                                jobject thiz) {
    void *cls = jni_call(env, 31, (void *)thiz, 0, 0, 0);
    void *fid = jni_call(env, 94, cls, (void *)"mNativePtr", (void *)"J", 0);
    return (long)jni_call(env, 101, (void *)thiz, fid, 0, 0);
}

/* ---------------- RegisterNatives path ---------------- */

static int native_add_impl(JNIEnv *env, jobject thiz, int a, int b) {
    (void)env;
    (void)thiz;
    return a + b;
}

/* Classic statically-linked JNI entry point (Java_com_example_Native_add). */
__attribute__((visibility("default"))) int Java_com_example_Native_add(
    JNIEnv *env, jobject thiz, int a, int b) {
    return native_add_impl(env, thiz, a, b);
}

static void native_xor_impl(JNIEnv *env, jobject thiz, jbyteArray arr,
                            unsigned char key) {
    (void)env;
    (void)thiz;
    jsize n = (jsize)(long)jni_call(env, 171, (void *)arr, 0, 0, 0);
    unsigned char buf[64];
    if (n > 64) n = 64;
    jni_call(env, 200, (void *)arr, (void *)(long)0, (void *)(long)n,
             (void *)buf);
    for (jsize i = 0; i < n; i++) buf[i] = (unsigned char)(buf[i] ^ key);
    /* SetByteArrayRegion = slot 208 */
    jni_call(env, 208, (void *)arr, (void *)(long)0, (void *)(long)n,
             (void *)buf);
}

typedef struct {
    const char *name;
    const char *signature;
    void *fnPtr;
} JNINativeMethod;

static JNINativeMethod methods[] = {
    {"native_add", "(II)I", (void *)native_add_impl},
    {"native_xor", "([BB)V", (void *)native_xor_impl},
};

__attribute__((visibility("default"))) int JNI_OnLoad(void *vm, void *reserved) {
    (void)reserved;
    /* JavaVM invoke interface: 3 reserved slots, then GetEnv at index 3. */
    void **vm_tbl = *(void ***)vm;
    get_env_t get_env = (get_env_t)vm_tbl[3];
    JNIEnv *env = 0;
    /* GetEnv(vm, &env, JNI_VERSION_1_6) */
    get_env(vm, (void **)&env, 0x00010006L);
    if (!env) return -1;
    /* FindClass = slot 6 */
    jclass cls = (jclass)jni_call(env, 6, (void *)"com/example/Native", 0, 0, 0);
    /* RegisterNatives = slot 215: (env, class, methods, count) */
    jni_call(env, 215, (void *)cls, (void *)methods, (void *)(long)2, 0);
    return 0x00010006;
}
