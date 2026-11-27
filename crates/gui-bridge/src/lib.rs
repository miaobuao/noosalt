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
fn init_android_ndk_context(
    env: &mut jni::JNIEnv<'_>,
    app_context: &jni::objects::JObject<'_>,
) -> Result<(), ()> {
    use std::ffi::c_void;
    use std::sync::OnceLock;

    static ANDROID_APP_CONTEXT: OnceLock<jni::objects::GlobalRef> = OnceLock::new();

    if ANDROID_APP_CONTEXT.get().is_some() {
        return Ok(());
    }
    if app_context.is_null() {
        return Err(());
    }
    let jvm = env.get_java_vm().map_err(|_| ())?;
    let global_ref = env.new_global_ref(app_context).map_err(|_| ())?;
    let jvm_ptr = jvm.get_java_vm_pointer().cast::<c_void>();
    if ANDROID_APP_CONTEXT.set(global_ref).is_ok()
        && let Some(stored_ctx) = ANDROID_APP_CONTEXT.get()
    {
        let ctx_ptr = stored_ctx.as_obj().as_raw().cast::<c_void>();
        #[allow(
            unsafe_code,
            reason = "Android DNS and network monitor require process-lifetime JavaVM and GlobalRef pointers"
        )]
        // SAFETY: `jvm_ptr` is the active process JavaVM pointer, and `ctx_ptr` comes from a
        // JNI `GlobalRef` stored in the `'static` `ANDROID_APP_CONTEXT` OnceLock for the process
        // lifetime. `OnceLock::set` succeeds at most once, guaranteeing single initialization.
        unsafe {
            node_bootstrap::install_android_jni_context(jvm_ptr, ctx_ptr);
        }
    }
    Ok(())
}

#[cfg(target_os = "android")]
#[allow(
    unsafe_code,
    reason = "JNI exported entry point required by Android runtime and Keystore bridge"
)]
#[unsafe(no_mangle)]
pub extern "system" fn Java_spacekernel_host_AndroidKeystoreHelper_nativeInit<'local>(
    mut env: jni::JNIEnv<'local>,
    class: jni::objects::JClass<'local>,
    app_context: jni::objects::JObject<'local>,
) -> jni::sys::jboolean {
    if init_android_ndk_context(&mut env, &app_context).is_err() {
        return jni::sys::JNI_FALSE;
    }
    match node_bootstrap::init_android_keyhost(&mut env, class) {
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
