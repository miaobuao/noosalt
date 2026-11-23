#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Peripheral platform key protection and explicitly approved recovery targets.
//! No resource authorization or implicit repository fallback lives here.

#[cfg(target_os = "android")]
mod android;
#[cfg(any(target_os = "android", test))]
mod android_envelope;
#[cfg(target_os = "android")]
pub use android::{AndroidKeystoreKeyHost, init_android_keyhost};

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple;

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub use apple::AppleKeychainKeyHost;

mod handover;
pub use handover::HandoverRecoveryMaterialHost;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::SecretServiceKeyHost;

#[cfg(not(target_arch = "wasm32"))]
mod recovery_file;
#[cfg(not(target_arch = "wasm32"))]
pub use recovery_file::FileRecoveryMaterialHost;

#[cfg(not(target_arch = "wasm32"))]
mod key_file;
#[cfg(not(target_arch = "wasm32"))]
pub use key_file::FileStoreKeyHost;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::WindowsDpapiKeyHost;

#[cfg(target_arch = "wasm32")]
pub mod wasm;
#[cfg(target_arch = "wasm32")]
pub use wasm::{WebStoreKeyHost, delete_store_key_host, flush_store_key_host, open_store_key_host};

mod secret;
