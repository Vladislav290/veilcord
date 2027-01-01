//! Veilcord Android Rust core: embedded Arti Tor + local proxy + Privacy Guard.

pub mod filter;
pub mod proxy;
pub mod tor;

use std::sync::OnceLock;

use tor::TorManager;

static MANAGER: OnceLock<TorManager> = OnceLock::new();

pub fn manager() -> &'static TorManager {
    MANAGER.get_or_init(TorManager::new)
}

#[cfg(target_os = "android")]
mod android_jni {
    use std::path::PathBuf;

    use jni::objects::{JClass, JString};
    use jni::sys::{jboolean, jint, jstring, JNI_FALSE, JNI_TRUE};
    use jni::JNIEnv;

    use crate::filter::should_block_connection;
    use crate::manager;

    fn init_logger() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            android_logger::init_once(
                android_logger::Config::default()
                    .with_max_level(log::LevelFilter::Info)
                    .with_tag("VeilcordCore"),
            );
        });
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_veilcord_android_core_NativeCore_nativeStartTor(
        mut env: JNIEnv,
        _class: JClass,
        state_dir: JString,
        cache_dir: JString,
        privacy_guard: jboolean,
    ) -> jint {
        init_logger();
        let state: String = match env.get_string(&state_dir) {
            Ok(s) => s.into(),
            Err(_) => return -1,
        };
        let cache: String = match env.get_string(&cache_dir) {
            Ok(s) => s.into(),
            Err(_) => return -1,
        };

        match manager().start(
            PathBuf::from(state),
            PathBuf::from(cache),
            privacy_guard != JNI_FALSE,
        ) {
            Ok(port) => port as jint,
            Err(err) => {
                log::error!("nativeStartTor failed: {err}");
                -1
            }
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_veilcord_android_core_NativeCore_nativeStopTor(
        _env: JNIEnv,
        _class: JClass,
    ) {
        init_logger();
        manager().stop();
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_veilcord_android_core_NativeCore_nativeGetTorStatusJson(
        env: JNIEnv,
        _class: JClass,
    ) -> jstring {
        let json = manager().status_json();
        match env.new_string(json) {
            Ok(s) => s.into_raw(),
            Err(_) => std::ptr::null_mut(),
        }
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_veilcord_android_core_NativeCore_nativeSetPrivacyGuard(
        _env: JNIEnv,
        _class: JClass,
        enabled: jboolean,
    ) {
        manager().set_privacy_guard(enabled != JNI_FALSE);
    }

    #[no_mangle]
    pub extern "system" fn Java_dev_veilcord_android_core_NativeCore_nativeShouldBlockUrl(
        mut env: JNIEnv,
        _class: JClass,
        host: JString,
        path: JString,
        tor_mode: jboolean,
        privacy_guard: jboolean,
    ) -> jboolean {
        let host_str: String = match env.get_string(&host) {
            Ok(s) => s.into(),
            Err(_) => return JNI_FALSE,
        };
        let path_str: Option<String> = env.get_string(&path).ok().map(Into::into);
        let blocked = should_block_connection(
            &host_str,
            path_str.as_deref(),
            tor_mode != JNI_FALSE,
            privacy_guard != JNI_FALSE,
        )
        .is_some();
        if blocked {
            JNI_TRUE
        } else {
            JNI_FALSE
        }
    }
}
