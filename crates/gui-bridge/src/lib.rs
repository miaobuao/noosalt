#![deny(unsafe_code)]

#[cfg(target_os = "android")]
#[allow(unsafe_code)]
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
    unused_qualifications,
    dead_code,
    unused_imports
)]
mod frb_generated;
