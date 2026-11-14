//! Peripheral platform key protection and explicitly approved recovery targets.
//! No resource authorization or implicit repository fallback lives here.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::SecretServiceKeyHost;

#[cfg(target_os = "linux")]
mod recovery_file;
#[cfg(target_os = "linux")]
pub use recovery_file::FileRecoveryMaterialHost;

#[cfg(any(target_os = "linux", all(test, target_arch = "wasm32")))]
mod secret;
