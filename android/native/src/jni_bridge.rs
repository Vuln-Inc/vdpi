use crate::{
    clear_engine_cache, engine_version, notify_route_change, run_auto_probe_json, run_doctor_json,
    snapshot_json, start_tunnel, stop_tunnel, AndroidConfig,
};
use jni::objects::{JClass, JString};
use jni::sys::{jint, jstring};
use jni::JNIEnv;
use std::os::unix::io::{FromRawFd, OwnedFd};
use std::panic::{catch_unwind, AssertUnwindSafe};

const MAX_CONFIG_JSON_BYTES: usize = 256 * 1024;

fn safe_jstring(env: &mut JNIEnv, value: &str) -> jstring {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
    match env.new_string(value) {
        Ok(s) => s.into_raw(),
        Err(_) => {
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            std::ptr::null_mut()
        }
    }
}

fn read_jstring_safe(env: &mut JNIEnv, input: &JString) -> Result<String, &'static str> {
    if input.is_null() {
        return Err("config JSON string is null");
    }
    match env.get_string(input) {
        Ok(s) => {
            if s.to_bytes().len() > MAX_CONFIG_JSON_BYTES {
                return Err("config JSON exceeds 256 KiB limit");
            }
            let owned: String = s.into();
            if owned.len() > MAX_CONFIG_JSON_BYTES {
                return Err("config JSON exceeds 256 KiB limit");
            }
            Ok(owned)
        }
        Err(_) => {
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            Err("failed to read JNI config JSON string")
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_vulninc_vdpi_engine_NativeEngine_nativeStart(
    mut env: JNIEnv,
    _class: JClass,
    tun_fd: jint,
    config_json: JString,
) -> jstring {
    // Adopt TUN fd ownership immediately before any fallible JNI call so every
    // early error return or panic automatically closes the detached fd via Drop.
    let owned_fd = if tun_fd > 2 {
        // SAFETY: `tun_fd` is greater than stdio fds (0, 1, 2) and exclusively detached by
        // Android's `ParcelFileDescriptor.detachFd()` for transfer into native ownership.
        Some(unsafe { OwnedFd::from_raw_fd(tun_fd) })
    } else {
        None
    };

    let result = catch_unwind(AssertUnwindSafe(|| {
        let Some(fd) = owned_fd else {
            return format!("invalid TUN file descriptor: {tun_fd}");
        };
        let raw_cfg = match read_jstring_safe(&mut env, &config_json) {
            Ok(s) => s,
            Err(msg) => return msg.to_string(),
        };
        let cfg = match AndroidConfig::from_json_str(&raw_cfg) {
            Ok(c) => c,
            Err(e) => return format!("invalid config JSON: {e}"),
        };
        match start_tunnel(fd, cfg) {
            Ok(()) => String::new(),
            Err(e) => format!("{e:#}"),
        }
    }));

    let msg = match result {
        Ok(m) => m,
        Err(_) => "native engine panicked during start".to_string(),
    };
    safe_jstring(&mut env, &msg)
}

#[no_mangle]
pub extern "system" fn Java_com_vulninc_vdpi_engine_NativeEngine_nativeStop(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = catch_unwind(AssertUnwindSafe(stop_tunnel));
}

#[no_mangle]
pub extern "system" fn Java_com_vulninc_vdpi_engine_NativeEngine_nativeConsoleText(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let payload = catch_unwind(AssertUnwindSafe(crate::console_text)).unwrap_or_default();
    safe_jstring(&mut env, &payload)
}

#[no_mangle]
pub extern "system" fn Java_com_vulninc_vdpi_engine_NativeEngine_nativeSnapshotJson(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let payload = catch_unwind(AssertUnwindSafe(snapshot_json))
        .unwrap_or_else(|_| r#"{"running":false}"#.to_string());
    safe_jstring(&mut env, &payload)
}

#[no_mangle]
pub extern "system" fn Java_com_vulninc_vdpi_engine_NativeEngine_nativeRunDoctor(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
) -> jstring {
    let payload = catch_unwind(AssertUnwindSafe(|| {
        let raw_cfg = match read_jstring_safe(&mut env, &config_json) {
            Ok(s) => s,
            Err(_) => return r#"{"ok":false,"checks":[]}"#.to_string(),
        };
        run_doctor_json(&raw_cfg)
    }))
    .unwrap_or_else(|_| r#"{"ok":false,"checks":[]}"#.to_string());
    safe_jstring(&mut env, &payload)
}

#[no_mangle]
pub extern "system" fn Java_com_vulninc_vdpi_engine_NativeEngine_nativeAutoProbe(
    mut env: JNIEnv,
    _class: JClass,
    config_json: JString,
) -> jstring {
    const FALLBACK: &str = r#"{"ok":false,"hosts":[],"recommended_mode":"tun","elapsed_ms":0,"winning_stage":null,"stage_label":null,"detail":"auto-probe failed"}"#;
    let payload = catch_unwind(AssertUnwindSafe(|| {
        let raw_cfg = match read_jstring_safe(&mut env, &config_json) {
            Ok(s) => s,
            Err(_) => return FALLBACK.to_string(),
        };
        run_auto_probe_json(&raw_cfg)
    }))
    .unwrap_or_else(|_| FALLBACK.to_string());
    safe_jstring(&mut env, &payload)
}

#[no_mangle]
pub extern "system" fn Java_com_vulninc_vdpi_engine_NativeEngine_nativeClearCache(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = catch_unwind(AssertUnwindSafe(clear_engine_cache));
}

#[no_mangle]
pub extern "system" fn Java_com_vulninc_vdpi_engine_NativeEngine_nativeNotifyRouteChange(
    _env: JNIEnv,
    _class: JClass,
) {
    let _ = catch_unwind(AssertUnwindSafe(notify_route_change));
}

#[no_mangle]
pub extern "system" fn Java_com_vulninc_vdpi_engine_NativeEngine_nativeVersion(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let ver = catch_unwind(AssertUnwindSafe(engine_version)).unwrap_or(env!("CARGO_PKG_VERSION"));
    safe_jstring(&mut env, ver)
}
