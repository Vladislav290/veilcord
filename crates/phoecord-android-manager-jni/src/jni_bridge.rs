//! Android JNI entry points for `dev.veilcord.manager.NativePatcher`.

use std::ffi::{CStr, CString};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::PathBuf;
use std::ptr;

use jni_sys::{JNIEnv, jclass, jobjectArray, jsize, jstring};

unsafe fn jstring_to_string(env: *mut JNIEnv, s: jstring) -> Option<String> {
    if env.is_null() || s.is_null() {
        return None;
    }
    let funcs = unsafe { *env };
    if funcs.is_null() {
        return None;
    }
    let get_utf = unsafe { (*funcs).GetStringUTFChars? };
    let rel_utf = unsafe { (*funcs).ReleaseStringUTFChars? };
    let chars = unsafe { get_utf(env, s, ptr::null_mut()) };
    if chars.is_null() {
        return None;
    }
    let out = unsafe { CStr::from_ptr(chars) }
        .to_string_lossy()
        .into_owned();
    unsafe { rel_utf(env, s, chars) };
    Some(out)
}

unsafe fn jstring_array_to_paths(env: *mut JNIEnv, arr: jobjectArray) -> Vec<PathBuf> {
    if env.is_null() || arr.is_null() {
        return Vec::new();
    }
    let funcs = unsafe { *env };
    if funcs.is_null() {
        return Vec::new();
    }
    let Some(get_len) = (unsafe { (*funcs).GetArrayLength }) else {
        return Vec::new();
    };
    let Some(get_elem) = (unsafe { (*funcs).GetObjectArrayElement }) else {
        return Vec::new();
    };
    let delete_ref = unsafe { (*funcs).DeleteLocalRef };

    let len: jsize = unsafe { get_len(env, arr) };
    if len <= 0 {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(len as usize);
    for i in 0..len {
        let obj = unsafe { get_elem(env, arr, i) };
        if !obj.is_null() {
            if let Some(s) = unsafe { jstring_to_string(env, obj as jstring) } {
                out.push(PathBuf::from(s));
            }
            if let Some(del) = delete_ref {
                unsafe { del(env, obj) };
            }
        }
    }
    out
}

unsafe fn string_to_jstring(env: *mut JNIEnv, text: &str) -> jstring {
    if env.is_null() {
        return ptr::null_mut();
    }
    let funcs = unsafe { *env };
    if funcs.is_null() {
        return ptr::null_mut();
    }
    let Some(new_utf) = (unsafe { (*funcs).NewStringUTF }) else {
        return ptr::null_mut();
    };
    let sanitized = text.replace('\0', "");
    let Ok(cstr) = CString::new(sanitized) else {
        return ptr::null_mut();
    };
    unsafe { new_utf(env, cstr.as_ptr()) }
}

fn guard_json(f: impl FnOnce() -> String) -> String {
    match catch_unwind(AssertUnwindSafe(f)) {
        Ok(json) => json,
        Err(_) => r#"{"ok":false,"error":"native patcher panicked"}"#.to_owned(),
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_veilcord_manager_NativePatcher_nativePatcherInfo(
    env: *mut JNIEnv,
    _class: jclass,
) -> jstring {
    let json = guard_json(crate::patcher_info_json);
    unsafe { string_to_jstring(env, &json) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_veilcord_manager_NativePatcher_nativeInspectApk(
    env: *mut JNIEnv,
    _class: jclass,
    apk_path: jstring,
) -> jstring {
    let path = unsafe { jstring_to_string(env, apk_path) };
    let json = guard_json(|| match path {
        Some(p) => crate::inspect_apk_json(&PathBuf::from(p)),
        None => r#"{"ok":false,"error":"null apk path"}"#.to_owned(),
    });
    unsafe { string_to_jstring(env, &json) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_veilcord_manager_NativePatcher_nativeCheckDiscord(
    env: *mut JNIEnv,
    _class: jclass,
    apk_paths: jobjectArray,
) -> jstring {
    let paths = unsafe { jstring_array_to_paths(env, apk_paths) };
    let json = guard_json(|| crate::check_discord_json(&paths));
    unsafe { string_to_jstring(env, &json) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn Java_dev_veilcord_manager_NativePatcher_nativePatchDiscord(
    env: *mut JNIEnv,
    _class: jclass,
    apk_paths: jobjectArray,
    loader_path: jstring,
    keystore_path: jstring,
    out_apk_path: jstring,
) -> jstring {
    let paths = unsafe { jstring_array_to_paths(env, apk_paths) };
    let loader = unsafe { jstring_to_string(env, loader_path) };
    let keystore = unsafe { jstring_to_string(env, keystore_path) };
    let out_apk = unsafe { jstring_to_string(env, out_apk_path) };
    let json = guard_json(|| match (loader, keystore, out_apk) {
        (Some(l), Some(k), Some(o)) => crate::patch_discord_json(
            &paths,
            &PathBuf::from(l),
            &PathBuf::from(k),
            &PathBuf::from(o),
        ),
        _ => r#"{"ok":false,"error":"null argument passed to nativePatchDiscord"}"#.to_owned(),
    });
    unsafe { string_to_jstring(env, &json) }
}
