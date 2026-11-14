//! Peripheral platform key protection. No resource authorization, repository
//! fallback or vendor types cross the consumer's StoreKeyHost contract.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::SecretServiceKeyHost;

#[cfg(any(target_os = "linux", all(test, target_arch = "wasm32")))]
mod secret;
