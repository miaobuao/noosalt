#![deny(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

#[cfg(target_os = "android")]
#[allow(
    unsafe_code,
    reason = "JNI exported entry point required by Android Keystore bridge"
)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_noosalt_app_AndroidKeystoreHelper_nativeInit<'local>(
    mut env: jni::JNIEnv<'local>,
    class: jni::objects::JClass<'local>,
) -> jni::sys::jboolean {
    match platform_keyhost::init_android_keyhost(&mut env, class) {
        Ok(()) => jni::sys::JNI_TRUE,
        Err(_) => jni::sys::JNI_FALSE,
    }
}

pub mod api;

#[allow(
    unsafe_code,
    clippy::all,
    clippy::allow_attributes_without_reason,
    clippy::undocumented_unsafe_blocks,
    clippy::multiple_unsafe_ops_per_block,
    clippy::unimplemented,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::let_underscore_future,
    clippy::let_underscore_must_use,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    unused_qualifications,
    dead_code,
    unused_imports,
    reason = "auto-generated Flutter Rust Bridge bindings"
)]
mod frb_generated;
