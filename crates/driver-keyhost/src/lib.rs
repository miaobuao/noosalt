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

use std::sync::{Arc, Mutex};

use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use zeroize::Zeroizing;

#[cfg(not(target_arch = "wasm32"))]
mod file;
#[cfg(not(target_arch = "wasm32"))]
pub use file::FileKeyPort;

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub use android::{AndroidKeystoreKeyPort, init_android_keyhost};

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

/// Validated non-empty installation identifier (`1..=128` bytes, trimmed, no control/NUL/path
/// separator characters) used to scope OS keychain aliases and attributes.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct InstallationId(String);

impl InstallationId {
    pub const MAX_LEN: usize = 128;

    pub fn new(raw: impl Into<String>) -> Result<Self, HalError> {
        let s = raw.into();
        if s.is_empty()
            || s.len() > Self::MAX_LEN
            || s.trim() != s
            || s.bytes()
                .any(|b| b.is_ascii_control() || matches!(b, b'/' | b'\\'))
        {
            return Err(HalError::Key(
                "invalid installation_id (must be trimmed non-empty <= 128B without control or separator chars)".into(),
            ));
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub(crate) fn generate_master_key() -> Result<Zeroizing<[u8; 32]>, HalError> {
    let mut key = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *key).map_err(|e| HalError::Key(format!("os csprng unavailable: {e}")))?;
    Ok(key)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn random_staging_suffix() -> Result<String, HalError> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).map_err(|e| HalError::Key(format!("os csprng unavailable: {e}")))?;
    Ok(hex::encode(raw))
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

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug)]
pub enum NativeKeyMode {
    OsKeychain { installation_id: InstallationId },
    ExplicitKeyFile { path: std::path::PathBuf },
    EphemeralMemory,
}

#[cfg(not(target_arch = "wasm32"))]
pub fn open_native_key_port(
    data_dir: &std::path::Path,
    mode: NativeKeyMode,
) -> Result<Arc<dyn KeyPort>, HalError> {
    match mode {
        NativeKeyMode::ExplicitKeyFile { path } => Ok(Arc::new(FileKeyPort::open(path)?)),
        NativeKeyMode::EphemeralMemory => Ok(Arc::new(MemoryKeyPort::new())),
        NativeKeyMode::OsKeychain { installation_id } => {
            #[cfg(target_os = "android")]
            {
                Ok(Arc::new(AndroidKeystoreKeyPort::open(
                    data_dir,
                    installation_id,
                )?))
            }
            #[cfg(target_os = "linux")]
            {
                let _ = data_dir;
                Ok(Arc::new(LinuxSecretServiceKeyPort::new(installation_id)))
            }
            #[cfg(any(target_os = "macos", target_os = "ios"))]
            {
                let _ = data_dir;
                Ok(Arc::new(AppleKeychainKeyPort::new(installation_id)))
            }
            #[cfg(windows)]
            {
                let _ = installation_id;
                Ok(Arc::new(WindowsDpapiKeyPort::open(data_dir)?))
            }
            #[cfg(not(any(
                target_os = "android",
                target_os = "linux",
                target_os = "macos",
                target_os = "ios",
                windows
            )))]
            {
                let _ = (data_dir, installation_id);
                Err(HalError::Key("OS keychain unavailable".into()))
            }
        }
    }
}

/// Opens the platform-appropriate installation master key port for a given storage root/namespace.
/// On native, respects an explicit `key_file` or `CLIENT_USE_KEY_FILE=1|true` opt-in; otherwise
/// strictly requires the OS keychain (fail-closed, never falls back to plaintext files).
pub fn open_platform_key_port(
    data_dir: &str,
    key_file: Option<&str>,
    installation_id: String,
) -> Result<Arc<dyn KeyPort>, HalError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let dir = std::path::Path::new(data_dir);
        let explicit = key_file.map(std::path::PathBuf::from).or_else(|| {
            std::env::var_os("CLIENT_USE_KEY_FILE")
                .is_some_and(|v| v == "1" || v == "true")
                .then(|| dir.join("store.key"))
        });
        let mode = match explicit {
            Some(path) => NativeKeyMode::ExplicitKeyFile { path },
            None => NativeKeyMode::OsKeychain {
                installation_id: InstallationId::new(installation_id)?,
            },
        };
        open_native_key_port(dir, mode)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = (key_file, installation_id);
        Ok(Arc::new(WebSubtleKeyPort::new(data_dir)?))
    }
}
