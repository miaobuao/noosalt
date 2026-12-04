//! Explicit operator-approved `0o600` non-following key file implementing [`KeyPort`].
//! Never used as an implicit fallback when OS keychain is requested.
//!
//! Security guarantees:
//! - Rejects symlinks (`O_NOFOLLOW` / `AT_SYMLINK_NOFOLLOW`), hardlinks (`nlink != 1`),
//!   and broad permissions (`mode & 0o077 != 0`) on Unix.
//! - Bounds file reads strictly (`<= 128` bytes via `Read::take`) preventing size-TOCTOU OOM.
//! - Creates staging file with `O_CREAT | O_EXCL | O_NOFOLLOW` at `0o600` and publishes without
//!   clobbering an existing target (`renameat_with(NOREPLACE)` or `linkat` + `unlinkat`) + parent fsync.

use std::ffi::OsString;
#[cfg(unix)]
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;
use std::sync::Arc;

use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::{generate_master_key, random_staging_suffix, run_blocking_key_io};

const MAX_KEY_FILE_BYTES: u64 = 128;

struct FileKeyInner {
    #[cfg(not(unix))]
    parent_path: PathBuf,
    file_name: OsString,
    #[cfg(unix)]
    parent_dir: File,
}

/// Explicit local `0o600` key file with non-following descriptor checks, atomic no-replace
/// publish, and parent directory fsync.
pub struct FileKeyPort {
    inner: Arc<FileKeyInner>,
    gate: AsyncMutex<()>,
}

enum PublishOutcome {
    Published,
    AlreadyExists,
}

impl FileKeyPort {
    /// Targets `path` (creating its parent directory if absent).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, HalError> {
        let path = path.as_ref();
        let file_name = path
            .file_name()
            .ok_or_else(|| HalError::Key("key file missing filename".into()))?
            .to_os_string();
        let parent_raw = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent_raw)
            .map_err(|e| HalError::Key(format!("create key parent dir: {e}")))?;
        let parent_path = parent_raw
            .canonicalize()
            .map_err(|e| HalError::Key(format!("canonicalize key parent dir: {e}")))?;
        #[cfg(unix)]
        let parent_dir = File::open(&parent_path)
            .map_err(|e| HalError::Key(format!("open key parent dir: {e}")))?;
        Ok(Self {
            inner: Arc::new(FileKeyInner {
                #[cfg(not(unix))]
                parent_path,
                file_name,
                #[cfg(unix)]
                parent_dir,
            }),
            gate: AsyncMutex::new(()),
        })
    }

    #[cfg(test)]
    fn write_new_key(&self, key: &[u8; 32]) -> Result<(), HalError> {
        match self.inner.try_publish_new_key(key)? {
            PublishOutcome::Published => Ok(()),
            PublishOutcome::AlreadyExists => {
                Err(HalError::Key("target key file already exists".into()))
            }
        }
    }
}

impl FileKeyInner {
    fn unique_staging_name(&self) -> Result<OsString, HalError> {
        let suffix = random_staging_suffix()?;
        let mut name = self.file_name.clone();
        name.push(".spacekernel-master-key-v1.pending.");
        name.push(suffix);
        Ok(name)
    }

    #[cfg(unix)]
    fn read_existing(&self) -> Result<Option<Zeroizing<[u8; 32]>>, HalError> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};

        let stat = match statat(
            &self.parent_dir,
            self.file_name.as_os_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(s) => s,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(HalError::Key(format!("stat key file: {e}"))),
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
            return Err(HalError::Key(
                "refusing non-regular file or symlink at key path".into(),
            ));
        }
        if (stat.st_mode & 0o077) != 0 {
            return Err(HalError::Key(
                "refusing key file with group/other permissions (must be 0o600)".into(),
            ));
        }
        if stat.st_nlink != 1 {
            return Err(HalError::Key("refusing hardlinked key file".into()));
        }

        let fd = openat(
            &self.parent_dir,
            self.file_name.as_os_str(),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| HalError::Key(format!("open key file (NOFOLLOW): {e}")))?;
        let file = File::from(fd);
        let meta = file
            .metadata()
            .map_err(|e| HalError::Key(format!("fstat key file: {e}")))?;
        #[allow(
            clippy::useless_conversion,
            reason = "st_dev is i32 on Darwin and u64 on Linux"
        )]
        let stat_dev = u64::try_from(stat.st_dev).ok();
        if !meta.is_file()
            || meta.nlink() != 1
            || (meta.permissions().mode() & 0o077) != 0
            || meta.len() > MAX_KEY_FILE_BYTES
            || stat_dev != Some(meta.dev())
            || meta.ino() != stat.st_ino
        {
            return Err(HalError::Key(
                "key file metadata failed strict 0o600/regular-file verification".into(),
            ));
        }

        let mut raw = Zeroizing::new(Vec::new());
        file.take(MAX_KEY_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| HalError::Key(format!("read key file: {e}")))?;
        if (raw.len() as u64) > MAX_KEY_FILE_BYTES {
            return Err(HalError::Key("key file exceeded max bounded length".into()));
        }
        parse_hex_key(&raw).map(Some)
    }

    #[cfg(not(unix))]
    fn read_existing(&self) -> Result<Option<Zeroizing<[u8; 32]>>, HalError> {
        let full = self.parent_path.join(&self.file_name);
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000): never follow symlinks/junctions atomically on open.
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let file = match opts.open(&full) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(HalError::Key(format!("open key file: {e}"))),
        };
        let meta = file
            .metadata()
            .map_err(|e| HalError::Key(format!("stat open key file: {e}")))?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            // FILE_ATTRIBUTE_REPARSE_POINT (0x0400)
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(HalError::Key(
                    "refusing symlink or reparse point key file".into(),
                ));
            }
        }
        if !meta.is_file() || meta.len() > MAX_KEY_FILE_BYTES {
            return Err(HalError::Key(
                "refusing symlink or invalid key file metadata".into(),
            ));
        }
        let mut raw = Zeroizing::new(Vec::new());
        file.take(MAX_KEY_FILE_BYTES.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| HalError::Key(format!("read key file: {e}")))?;
        if (raw.len() as u64) > MAX_KEY_FILE_BYTES {
            return Err(HalError::Key("key file exceeded max bounded length".into()));
        }
        parse_hex_key(&raw).map(Some)
    }

    #[cfg(unix)]
    fn try_publish_new_key(&self, key: &[u8; 32]) -> Result<PublishOutcome, HalError> {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, unlinkat};

        let staging_name = self.unique_staging_name()?;
        let mode_600 = Mode::from_raw_mode(0o600);
        let fd = openat(
            &self.parent_dir,
            staging_name.as_os_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            mode_600,
        )
        .map_err(|e| HalError::Key(format!("create exclusive 0o600 staging key file: {e}")))?;
        let mut staged = File::from(fd);

        let encoded = Zeroizing::new(hex::encode(key));
        if let Err(e) = staged
            .write_all(encoded.as_bytes())
            .and_then(|()| staged.sync_all())
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort staging cleanup after write/sync failure"
            )]
            let _ = unlinkat(&self.parent_dir, staging_name.as_os_str(), AtFlags::empty());
            return Err(HalError::Key(format!("write/fsync staging key file: {e}")));
        }
        drop(staged);
        if let Err(e) = self.parent_dir.sync_all() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort staging cleanup after pre-publish parent fsync failure"
            )]
            let _ = unlinkat(&self.parent_dir, staging_name.as_os_str(), AtFlags::empty());
            return Err(HalError::Key(format!("fsync key dir before publish: {e}")));
        }

        // Publish atomically without replacing an existing target key or symlink!
        // On Linux/Apple/Android/Redox, `renameat_with(NOREPLACE)` never creates an intermediate
        // `st_nlink == 2` hardlink window that could brick `read_existing` after a crash.
        #[cfg(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "android",
            target_os = "redox"
        ))]
        let publish_res = rustix::fs::renameat_with(
            &self.parent_dir,
            staging_name.as_os_str(),
            &self.parent_dir,
            self.file_name.as_os_str(),
            rustix::fs::RenameFlags::NOREPLACE,
        );
        #[cfg(not(any(
            target_os = "linux",
            target_vendor = "apple",
            target_os = "android",
            target_os = "redox"
        )))]
        let publish_res = rustix::fs::linkat(
            &self.parent_dir,
            staging_name.as_os_str(),
            &self.parent_dir,
            self.file_name.as_os_str(),
            AtFlags::empty(),
        )
        .and_then(|()| unlinkat(&self.parent_dir, staging_name.as_os_str(), AtFlags::empty()));

        if let Err(e) = publish_res {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort staging cleanup on failed no-replace publish"
            )]
            let _ = unlinkat(&self.parent_dir, staging_name.as_os_str(), AtFlags::empty());
            if e == rustix::io::Errno::EXIST {
                return Ok(PublishOutcome::AlreadyExists);
            }
            return Err(HalError::Key(format!(
                "atomic no-replace key file publish failed: {e}"
            )));
        }
        self.parent_dir
            .sync_all()
            .map_err(|e| HalError::Key(format!("fsync key dir after publish: {e}")))?;
        Ok(PublishOutcome::Published)
    }

    #[cfg(not(unix))]
    fn try_publish_new_key(&self, key: &[u8; 32]) -> Result<PublishOutcome, HalError> {
        let staging_name = self.unique_staging_name()?;
        let staging = self.parent_path.join(&staging_name);
        let target = self.parent_path.join(&self.file_name);
        let encoded = Zeroizing::new(hex::encode(key));
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            // Exclusive sharing (0) prevents concurrent non-owner reads during staging.
            opts.share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut staged = opts
            .open(&staging)
            .map_err(|e| HalError::Key(format!("create staging key file: {e}")))?;
        let write_res = staged
            .write_all(encoded.as_bytes())
            .and_then(|()| staged.sync_all());
        drop(staged);
        if let Err(e) = write_res {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of staging file after write/sync failure"
            )]
            let _ = std::fs::remove_file(&staging);
            return Err(HalError::Key(format!("write/fsync staging key file: {e}")));
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            use windows_sys::Win32::Foundation::{
                ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, GetLastError,
            };
            use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

            let src_w: Vec<u16> = staging
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let dst_w: Vec<u16> = target
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            #[allow(
                unsafe_code,
                reason = "MoveFileExW(MOVEFILE_WRITE_THROUGH) atomic write-through no-replace publish"
            )]
            // SAFETY: Both pointers are NUL-terminated UTF-16 slices live for the call.
            let moved =
                unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
            if moved == 0 {
                #[allow(
                    unsafe_code,
                    reason = "GetLastError reads thread-local Win32 error immediately after MoveFileExW"
                )]
                // SAFETY: GetLastError has no pointer arguments or preconditions.
                let err_code = unsafe { GetLastError() };
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of staging file after failed no-replace publish"
                )]
                let _ = std::fs::remove_file(&staging);
                if err_code == ERROR_ALREADY_EXISTS || err_code == ERROR_FILE_EXISTS {
                    return Ok(PublishOutcome::AlreadyExists);
                }
                return Err(HalError::Key(format!(
                    "atomic no-replace key file publish failed (win32 error {err_code})"
                )));
            }
            return Ok(PublishOutcome::Published);
        }
        #[cfg(not(windows))]
        {
            if std::fs::symlink_metadata(&target).is_ok() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of staging file when target already exists"
                )]
                let _ = std::fs::remove_file(&staging);
                return Ok(PublishOutcome::AlreadyExists);
            }
            if let Err(e) = std::fs::rename(&staging, &target) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of staging file after rename failure"
                )]
                let _ = std::fs::remove_file(&staging);
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    return Ok(PublishOutcome::AlreadyExists);
                }
                return Err(HalError::Key(format!("publish key file: {e}")));
            }
            Ok(PublishOutcome::Published)
        }
    }

    fn wipe_sync(&self) -> Result<(), HalError> {
        #[cfg(unix)]
        {
            use rustix::fs::{AtFlags, unlinkat};
            match unlinkat(
                &self.parent_dir,
                self.file_name.as_os_str(),
                AtFlags::empty(),
            ) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(e) => return Err(HalError::Key(format!("unlink key file: {e}"))),
            }
            self.parent_dir
                .sync_all()
                .map_err(|e| HalError::Key(format!("fsync key dir after wipe: {e}")))?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let p = self.parent_path.join(&self.file_name);
            match std::fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(HalError::Key(format!("remove key file: {e}"))),
            }
            Ok(())
        }
    }
}

fn parse_hex_key(raw: &[u8]) -> Result<Zeroizing<[u8; 32]>, HalError> {
    let decoded = Zeroizing::new(
        hex::decode(raw.trim_ascii()).map_err(|_| HalError::Key("corrupt hex key file".into()))?,
    );
    let arr: [u8; 32] = decoded
        .as_slice()
        .try_into()
        .map_err(|_| HalError::Key("master key must be exactly 32 bytes".into()))?;
    Ok(Zeroizing::new(arr))
}

impl KeyPort for FileKeyPort {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::FileProtected
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        Box::pin(async move {
            let _guard = self.gate.lock().await;
            let inner = Arc::clone(&self.inner);
            run_blocking_key_io(move || {
                if let Some(existing) = inner.read_existing()? {
                    return Ok(existing);
                }
                let key = generate_master_key()?;
                match inner.try_publish_new_key(&key)? {
                    PublishOutcome::Published => Ok(key),
                    PublishOutcome::AlreadyExists => inner.read_existing()?.ok_or_else(|| {
                        HalError::Key("key file vanished during concurrent creation".into())
                    }),
                }
            })
            .await
        })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let _guard = self.gate.lock().await;
            let inner = Arc::clone(&self.inner);
            run_blocking_key_io(move || inner.wipe_sync()).await
        })
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "spacekernel-driver-keyhost-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[tokio::test]
    async fn file_key_port_roundtrip_enforces_0600_and_rejects_symlinks_and_broad_perms() {
        let dir = temp_dir("security");

        // 1. Valid creation enforces 0o600 and idempotent reload + wipe
        let key_path = dir.join("master.key");
        let port = FileKeyPort::open(&key_path).expect("open");
        let k1 = port.load_or_create_master_key().await.expect("create");
        let mode = std::fs::symlink_metadata(&key_path)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let k2 = port.load_or_create_master_key().await.expect("reload");
        assert_eq!(*k1, *k2);

        // 2. Broad permissions (0o644) MUST fail closed!
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(
            port.load_or_create_master_key().await.is_err(),
            "0o644 key file must be rejected"
        );
        port.wipe_master_key().await.expect("wipe");
        assert!(!key_path.exists());

        // 3. Symlink at target path MUST be rejected (no symlink following or clobber)!
        let decoy = dir.join("decoy.txt");
        std::fs::write(&decoy, "do-not-touch").expect("decoy");
        symlink(&decoy, &key_path).expect("symlink");
        assert!(
            port.load_or_create_master_key().await.is_err(),
            "Symlink at key path must be rejected"
        );
        assert_eq!(
            std::fs::read_to_string(&decoy).expect("decoy intact"),
            "do-not-touch"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn file_key_port_no_replace_and_stale_pending_recovery() {
        use std::os::unix::fs::MetadataExt;

        let dir = temp_dir("noreplace");
        let key_path = dir.join("master.key");
        // Pre-plant stale legacy `.pending` file as if an earlier crash happened mid-staging.
        std::fs::write(
            dir.join("master.key.spacekernel-master-key-v1.pending"),
            "stale",
        )
        .expect("stale");

        let port = FileKeyPort::open(&key_path).expect("open");
        let k1 = port.load_or_create_master_key().await.expect("create");
        let meta = std::fs::symlink_metadata(&key_path).expect("meta");
        assert_eq!(meta.nlink(), 1, "renameat(NOREPLACE) must leave nlink == 1");

        // Direct `write_new_key` over an existing target MUST fail without clobbering or leaking staging files.
        let other_key = [0xEE; 32];
        assert!(
            port.write_new_key(&other_key).is_err(),
            "no-replace publish must reject overwriting existing key"
        );
        let k2 = port.load_or_create_master_key().await.expect("reload");
        assert_eq!(*k1, *k2, "existing key must remain intact");
        assert_eq!(
            std::fs::symlink_metadata(&key_path).expect("meta").nlink(),
            1
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
