#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Peripheral platform master-key protection driver implementing ONLY `node_substrate::hal::KeyPort`.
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

pub mod android_blob;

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

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn run_blocking_key_io<T, F>(f: F) -> Result<T, HalError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, HalError> + Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle
            .spawn_blocking(f)
            .await
            .map_err(|e| HalError::Key(format!("blocking keyhost task failed: {e}")))?,
        Err(_) => f(),
    }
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
                Ok(Arc::new(WindowsDpapiKeyPort::open(
                    data_dir,
                    installation_id,
                )?))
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

#[cfg(not(target_arch = "wasm32"))]
const INSTALLATION_ID_FILE: &str = "installation.id";

/// Reads an existing persisted random installation anchor inside `data_dir` without creating one.
/// Used during account purge so OS Keychain / Keystore cleanup targets the exact persisted anchor
/// even if the directory was moved or renamed since creation.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_existing_installation_id(
    data_dir: &std::path::Path,
) -> Result<Option<InstallationId>, HalError> {
    let path = data_dir.join(INSTALLATION_ID_FILE);
    match std::fs::read_to_string(&path) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(HalError::Key(
                    "persisted installation.id anchor is empty".into(),
                ));
            }
            Ok(Some(InstallationId::new(trimmed)?))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(HalError::Key(format!("read installation.id anchor: {e}"))),
    }
}

/// Loads or atomically creates a random 128-bit hex `installation.id` anchor file inside
/// `data_dir`, decoupling OS Keychain / Android Keystore lookup from the filesystem path.
#[cfg(not(target_arch = "wasm32"))]
pub fn resolve_or_create_installation_id(
    data_dir: &std::path::Path,
) -> Result<InstallationId, HalError> {
    if let Some(existing) = read_existing_installation_id(data_dir)? {
        return Ok(existing);
    }
    std::fs::create_dir_all(data_dir)
        .map_err(|e| HalError::Key(format!("create data_dir for installation anchor: {e}")))?;
    let mut raw_id = [0u8; 16];
    getrandom::fill(&mut raw_id)
        .map_err(|e| HalError::Key(format!("os csprng unavailable: {e}")))?;
    let id_hex = hex::encode(raw_id);
    let candidate = InstallationId::new(id_hex.clone())?;
    let final_path = data_dir.join(INSTALLATION_ID_FILE);
    let staging_path = data_dir.join(format!(
        ".installation.id.pending.{}",
        random_staging_suffix()?
    ));

    let write_res: Result<(), std::io::Error> = (|| {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&staging_path)?;
        file.write_all(id_hex.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of failed installation anchor staging file"
        )]
        let _ = std::fs::remove_file(&staging_path);
        return Err(HalError::Key(format!(
            "write installation.id staging file: {e}"
        )));
    }

    // `hard_link` is atomic and fails with `AlreadyExists` if another process won the race.
    match std::fs::hard_link(&staging_path, &final_path) {
        Ok(()) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort unlink of temporary staging link after atomic publish"
            )]
            let _ = std::fs::remove_file(&staging_path);
            #[cfg(unix)]
            if let Ok(dir_fd) = std::fs::File::open(data_dir) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort parent directory fsync"
                )]
                let _ = dir_fd.sync_all();
            }
            Ok(candidate)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of losing staging file"
            )]
            let _ = std::fs::remove_file(&staging_path);
            read_existing_installation_id(data_dir)?.ok_or_else(|| {
                HalError::Key("installation.id disappeared after concurrent creation".into())
            })
        }
        Err(_) => {
            // Filesystems without hard-link support (e.g. FAT/certain mobile FUSE mounts):
            // fall back to atomic rename only if target still does not exist.
            if let Some(existing) = read_existing_installation_id(data_dir)? {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of staging file"
                )]
                let _ = std::fs::remove_file(&staging_path);
                return Ok(existing);
            }
            std::fs::rename(&staging_path, &final_path).map_err(|e| {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of staging file after rename failure"
                )]
                let _ = std::fs::remove_file(&staging_path);
                HalError::Key(format!("publish installation.id anchor: {e}"))
            })?;
            #[cfg(unix)]
            if let Ok(dir_fd) = std::fs::File::open(data_dir) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort parent directory fsync"
                )]
                let _ = dir_fd.sync_all();
            }
            Ok(candidate)
        }
    }
}

/// Opens the platform-appropriate installation master key port for a given storage root/namespace.
/// On native, respects an explicit `key_file` or `CLIENT_USE_KEY_FILE=1|true` opt-in; otherwise
/// resolves the persisted random `installation.id` anchor inside `data_dir` and strictly requires
/// the OS keychain (fail-closed, never falls back to plaintext files).
pub fn open_platform_key_port(
    data_dir: &str,
    key_file: Option<&str>,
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
                installation_id: resolve_or_create_installation_id(dir)?,
            },
        };
        open_native_key_port(dir, mode)
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = key_file;
        Ok(Arc::new(WebSubtleKeyPort::new(data_dir)?))
    }
}

/// Best-effort wipe of the OS keychain / Web Crypto entry bound to `data_dir` using ONLY an
/// already-persisted `installation.id` anchor (never creates a new anchor file during purge).
pub async fn wipe_platform_key_port(
    data_dir: &str,
    key_file: Option<&str>,
) -> Result<(), HalError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let dir = std::path::Path::new(data_dir);
        let explicit = key_file.map(std::path::PathBuf::from).or_else(|| {
            std::env::var_os("CLIENT_USE_KEY_FILE")
                .is_some_and(|v| v == "1" || v == "true")
                .then(|| dir.join("store.key"))
        });
        let mode = match explicit {
            Some(path) => {
                if !path.exists() {
                    return Ok(());
                }
                NativeKeyMode::ExplicitKeyFile { path }
            }
            None => {
                let Some(installation_id) = read_existing_installation_id(dir)? else {
                    return Ok(());
                };
                NativeKeyMode::OsKeychain { installation_id }
            }
        };
        let kp = open_native_key_port(dir, mode)?;
        kp.wipe_master_key().await
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = key_file;
        let kp = WebSubtleKeyPort::new(data_dir)?;
        kp.wipe_master_key().await
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod installation_anchor_tests {
    use super::*;

    #[test]
    fn installation_id_anchor_persists_across_directory_move_and_read_does_not_create() {
        let base = std::env::temp_dir().join(format!(
            "sk-anchor-test-{}",
            random_staging_suffix().expect("suffix")
        ));
        let dir_a = base.join("slot-a");
        let dir_b = base.join("slot-renamed-b");
        std::fs::create_dir_all(&dir_a).expect("mkdir");

        // read_existing_installation_id MUST NOT create an anchor file.
        assert!(
            read_existing_installation_id(&dir_a)
                .expect("read missing")
                .is_none()
        );
        assert!(!dir_a.join(INSTALLATION_ID_FILE).exists());

        let id1 = resolve_or_create_installation_id(&dir_a).expect("create anchor");
        assert_eq!(id1.as_str().len(), 32);
        let id2 = resolve_or_create_installation_id(&dir_a).expect("reload anchor");
        assert_eq!(id1, id2);

        // Moving/renaming the account directory MUST preserve the exact same installation_id!
        std::fs::rename(&dir_a, &dir_b).expect("rename dir");
        let id_after_move = read_existing_installation_id(&dir_b)
            .expect("read after move")
            .expect("some");
        assert_eq!(id1, id_after_move);

        let _ = std::fs::remove_dir_all(&base);
    }
}
