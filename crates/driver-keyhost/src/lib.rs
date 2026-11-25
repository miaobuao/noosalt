#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Peripheral platform master-key protection driver implementing ONLY `node_substrate::hal::KeyPort`
//!.
//!
//! Strictly domain-agnostic: stores, loads, and wipes a 32-byte installation master key with
//! platform-appropriate protection (OS Keychain / DPAPI / Web Crypto non-extractable wrapping key
//! / explicit operator-approved `0o600` key file / in-memory software key).

use std::sync::Mutex;

use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use zeroize::Zeroizing;

#[cfg(not(target_arch = "wasm32"))]
mod file;
#[cfg(not(target_arch = "wasm32"))]
pub use file::FileKeyPort;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::LinuxSecretServiceKeyPort;

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub use apple::AppleKeychainKeyPort;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::WindowsDpapiKeyPort;

#[cfg(target_arch = "wasm32")]
mod wasm;
#[cfg(target_arch = "wasm32")]
pub use wasm::WebSubtleKeyPort;

pub(crate) fn generate_master_key() -> Result<Zeroizing<[u8; 32]>, HalError> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *key).map_err(|e| HalError::Key(format!("os csprng unavailable: {e}")))?;
    Ok(key)
}

/// Ephemeral in-memory software key port (explicitly selected for ephemeral sessions/tests;
/// never used as a silent fallback for OS keychain failures).
pub struct MemoryKeyPort {
    key: Mutex<Option<Zeroizing<[u8; 32]>>>,
}

impl MemoryKeyPort {
    pub fn new() -> Self {
        Self {
            key: Mutex::new(None),
        }
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            key: Mutex::new(Some(Zeroizing::new(seed))),
        }
    }
}

impl Default for MemoryKeyPort {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyPort for MemoryKeyPort {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::SoftwareMemory
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        Box::pin(async move {
            let mut guard = self
                .key
                .lock()
                .map_err(|_| HalError::Key("memory key lock poisoned".into()))?;
            if let Some(ref existing) = *guard {
                return Ok(existing.clone());
            }
            let generated = generate_master_key()?;
            *guard = Some(generated.clone());
            Ok(generated)
        })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let mut guard = self
                .key
                .lock()
                .map_err(|_| HalError::Key("memory key lock poisoned".into()))?;
            *guard = None;
            Ok(())
        })
    }
}
