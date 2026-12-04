//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) implementation of [`KeyPort`].
//!
//! Security guarantees:
//! - Enforces non-null `NonNull<u8>` + non-zero `NonZeroUsize` (`<= isize::MAX`) on `DpapiBuffer`
//!   before slice creation, via an explicit `unsafe fn from_output` boundary.
//! - Opens files atomically with `FILE_FLAG_OPEN_REPARSE_POINT` and checks `FILE_ATTRIBUTE_REPARSE_POINT`
//!   on the opened handle (closing symlink/junction TOCTOU) with bounded `<= 16 KiB` reads.
//! - Uses exclusive-share (`share_mode(0)`) staging file + `sync_all()` +
//!   `MoveFileExW(MOVEFILE_WRITE_THROUGH)` (no-replace) with `ERROR_ALREADY_EXISTS` concurrent
//!   first-boot convergence.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::ptr::{NonNull, null, null_mut};
use std::sync::Arc;

use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use tokio::sync::Mutex as AsyncMutex;
use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, GetLastError, LocalFree,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
use zeroize::{Zeroize, Zeroizing};

use crate::{InstallationId, generate_master_key, random_staging_suffix, run_blocking_key_io};

const ENTROPY_DOMAIN_PREFIX: &[u8] = b"spacekernel-dpapi-master-key-v1:";
const MAX_DPAPI_BLOB_BYTES: u64 = 16 * 1024;
const KEY_FILE_NAME: &str = "master.key.dpapi";
// FILE_FLAG_OPEN_REPARSE_POINT (0x0020_0000): never follow symlinks/junctions atomically on open.
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
// FILE_ATTRIBUTE_REPARSE_POINT (0x0400)
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

enum PublishOutcome {
    Published,
    AlreadyExists,
}

/// Owned non-null, non-empty Windows `LocalAlloc` buffer returned by DPAPI FFI.
/// Zeroizes its contents and calls `LocalFree` exactly once on drop.
struct DpapiBuffer {
    ptr: NonNull<u8>,
    len: NonZeroUsize,
}

impl DpapiBuffer {
    /// Wraps a Windows DPAPI output buffer into an owned zeroizing `LocalFree` guard.
    ///
    /// # Safety
    /// `blob` must be the output of a successful `CryptProtectData` or `CryptUnprotectData`
    /// call whose `pbData` (when non-null) is owned via `LocalAlloc` with `cbData` initialized bytes.
    #[allow(
        unsafe_code,
        reason = "Constructor assumes raw LocalAlloc ownership and initialized-length invariants from Win32 DPAPI"
    )]
    unsafe fn from_output(blob: CRYPT_INTEGER_BLOB, empty_err: &str) -> Result<Self, HalError> {
        let Some(ptr) = NonNull::new(blob.pbData) else {
            return Err(HalError::Key(empty_err.into()));
        };
        let max_slice_len = usize::try_from(isize::MAX).unwrap_or(0);
        let valid_len = usize::try_from(blob.cbData)
            .ok()
            .filter(|&n| n <= max_slice_len)
            .and_then(NonZeroUsize::new);
        let Some(len) = valid_len else {
            #[allow(
                unsafe_code,
                reason = "Free zero-length or oversized DPAPI LocalAlloc pointer before returning error"
            )]
            // SAFETY: `ptr` is non-null and owned under LocalAlloc from a successful DPAPI call.
            unsafe {
                LocalFree(ptr.as_ptr().cast());
            }
            return Err(HalError::Key(empty_err.into()));
        };
        Ok(Self { ptr, len })
    }

    fn as_slice(&self) -> &[u8] {
        #[allow(
            unsafe_code,
            reason = "Read validated non-null non-empty <= isize::MAX DPAPI output slice before LocalFree"
        )]
        // SAFETY: `self.ptr` is non-null and points to `self.len.get()` (<= isize::MAX) initialized bytes.
        unsafe {
            std::slice::from_raw_parts(self.ptr.as_ptr(), self.len.get())
        }
    }
}

impl Drop for DpapiBuffer {
    fn drop(&mut self) {
        #[allow(
            unsafe_code,
            reason = "Windows DPAPI output buffer must be zeroized before LocalFree"
        )]
        // SAFETY: `self.ptr` is non-null and owns `self.len.get()` (<= isize::MAX) writable bytes from LocalAlloc.
        unsafe {
            std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len.get()).zeroize();
        }
        #[allow(
            unsafe_code,
            reason = "Windows DPAPI output buffer was allocated by LocalAlloc"
        )]
        // SAFETY: `self.ptr` is non-null and freed exactly once on Drop.
        unsafe {
            LocalFree(self.ptr.as_ptr().cast());
        }
    }
}

struct WindowsDpapiInner {
    dir: PathBuf,
    entropy: Vec<u8>,
}

/// Windows DPAPI-sealed installation master key adapter.
pub struct WindowsDpapiKeyPort {
    inner: Arc<WindowsDpapiInner>,
    gate: AsyncMutex<()>,
}

impl WindowsDpapiKeyPort {
    pub fn open(dir: impl AsRef<Path>, installation_id: InstallationId) -> Result<Self, HalError> {
        std::fs::create_dir_all(dir.as_ref())
            .map_err(|e| HalError::Key(format!("create dpapi dir: {e}")))?;
        let canonical = dir
            .as_ref()
            .canonicalize()
            .map_err(|e| HalError::Key(format!("canonicalize dpapi dir: {e}")))?;
        let id_bytes = installation_id.as_str().as_bytes();
        let mut entropy = Vec::with_capacity(ENTROPY_DOMAIN_PREFIX.len() + id_bytes.len());
        entropy.extend_from_slice(ENTROPY_DOMAIN_PREFIX);
        entropy.extend_from_slice(id_bytes);
        Ok(Self {
            inner: Arc::new(WindowsDpapiInner {
                dir: canonical,
                entropy,
            }),
            gate: AsyncMutex::new(()),
        })
    }
}

impl WindowsDpapiInner {
    fn key_path(&self) -> PathBuf {
        self.dir.join(KEY_FILE_NAME)
    }

    fn read_existing(&self) -> Result<Option<Zeroizing<[u8; 32]>>, HalError> {
        let key_path = self.key_path();
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&key_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(HalError::Key(format!("open dpapi key: {e}"))),
        };
        let meta = file
            .metadata()
            .map_err(|e| HalError::Key(format!("stat open dpapi key: {e}")))?;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(HalError::Key(
                "refusing symlink or reparse point DPAPI key file".into(),
            ));
        }
        if !meta.is_file() || meta.len() > MAX_DPAPI_BLOB_BYTES {
            return Err(HalError::Key(
                "refusing non-regular or oversized DPAPI key file".into(),
            ));
        }
        let mut sealed = Vec::new();
        file.take(MAX_DPAPI_BLOB_BYTES.saturating_add(1))
            .read_to_end(&mut sealed)
            .map_err(|e| HalError::Key(format!("read dpapi key: {e}")))?;
        if (sealed.len() as u64) > MAX_DPAPI_BLOB_BYTES {
            return Err(HalError::Key("DPAPI blob exceeded max bounded size".into()));
        }
        let plain = dpapi_unprotect(&sealed, &self.entropy)?;
        let arr: [u8; 32] = plain
            .as_slice()
            .try_into()
            .map_err(|_| HalError::Key("corrupt 32B dpapi key".into()))?;
        Ok(Some(Zeroizing::new(arr)))
    }

    fn try_publish_sealed(&self, sealed: &[u8]) -> Result<PublishOutcome, HalError> {
        let key_path = self.key_path();
        let staging = self.dir.join(format!(
            ".spacekernel-dpapi-master-key-v1.pending.{}",
            random_staging_suffix()?
        ));
        let mut staged = OpenOptions::new()
            .create_new(true)
            .write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&staging)
            .map_err(|e| HalError::Key(format!("create dpapi staging file: {e}")))?;
        let write_res = staged.write_all(sealed).and_then(|()| staged.sync_all());
        // Always close handle before moving or unlinking on Windows (avoids ERROR_SHARING_VIOLATION).
        drop(staged);
        if let Err(e) = write_res {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of dpapi staging file after handle close"
            )]
            let _ = std::fs::remove_file(&staging);
            return Err(HalError::Key(format!("write/fsync dpapi staging: {e}")));
        }

        let src_w = wide_null_terminated(&staging);
        let dst_w = wide_null_terminated(&key_path);
        #[allow(
            unsafe_code,
            reason = "MoveFileExW(MOVEFILE_WRITE_THROUGH) atomic write-through no-replace publish"
        )]
        // SAFETY: Both pointers are NUL-terminated UTF-16 slices live for the call.
        let moved = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
        if moved == 0 {
            #[allow(
                unsafe_code,
                reason = "GetLastError reads thread-local Win32 error immediately after MoveFileExW"
            )]
            // SAFETY: GetLastError has no pointer arguments or preconditions.
            let err_code = unsafe { GetLastError() };
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of dpapi staging file"
            )]
            let _ = std::fs::remove_file(&staging);
            if err_code == ERROR_ALREADY_EXISTS || err_code == ERROR_FILE_EXISTS {
                return Ok(PublishOutcome::AlreadyExists);
            }
            return Err(HalError::Key(format!(
                "MoveFileExW no-replace dpapi publish failed (win32 error {err_code})"
            )));
        }
        Ok(PublishOutcome::Published)
    }
}

fn wide_null_terminated(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
}

fn dpapi_protect(plain: &[u8], entropy_bytes: &[u8]) -> Result<Vec<u8>, HalError> {
    if plain.is_empty() {
        return Err(HalError::Key("empty DPAPI plaintext".into()));
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len()).map_err(|_| HalError::Key("dpapi len".into()))?,
        pbData: plain.as_ptr().cast_mut(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy_bytes.len())
            .map_err(|_| HalError::Key("dpapi entropy len".into()))?,
        pbData: entropy_bytes.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    #[allow(unsafe_code, reason = "Windows DPAPI CryptProtectData FFI call")]
    // SAFETY: input (non-empty) and entropy (non-empty) point to valid immutable slices for the call duration.
    let ok = unsafe {
        CryptProtectData(
            &input,
            null(),
            &entropy,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(HalError::Key("CryptProtectData failed".into()));
    }
    #[allow(
        unsafe_code,
        reason = "Wrap CryptProtectData LocalAlloc output buffer in owning guard"
    )]
    // SAFETY: CryptProtectData succeeded and transferred LocalAlloc ownership of `output`.
    let guard =
        unsafe { DpapiBuffer::from_output(output, "CryptProtectData returned empty blob") }?;
    Ok(guard.as_slice().to_vec())
}

fn dpapi_unprotect(sealed: &[u8], entropy_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, HalError> {
    if sealed.is_empty() {
        return Err(HalError::Key("empty DPAPI sealed blob".into()));
    }
    let input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(sealed.len()).map_err(|_| HalError::Key("dpapi len".into()))?,
        pbData: sealed.as_ptr().cast_mut(),
    };
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy_bytes.len())
            .map_err(|_| HalError::Key("dpapi entropy len".into()))?,
        pbData: entropy_bytes.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    #[allow(unsafe_code, reason = "Windows DPAPI CryptUnprotectData FFI call")]
    // SAFETY: input (non-empty) and entropy (non-empty) point to valid immutable slices for the call duration.
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            null_mut(),
            &entropy,
            null(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(HalError::Key("CryptUnprotectData failed".into()));
    }
    #[allow(
        unsafe_code,
        reason = "Wrap CryptUnprotectData LocalAlloc output buffer in owning guard"
    )]
    // SAFETY: CryptUnprotectData succeeded and transferred LocalAlloc ownership of `output`.
    let guard =
        unsafe { DpapiBuffer::from_output(output, "CryptUnprotectData returned empty plaintext") }?;
    Ok(Zeroizing::new(guard.as_slice().to_vec()))
}

impl KeyPort for WindowsDpapiKeyPort {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::OsKeychain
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
                let sealed = dpapi_protect(&*key, &inner.entropy)?;
                match inner.try_publish_sealed(&sealed)? {
                    PublishOutcome::Published => Ok(key),
                    PublishOutcome::AlreadyExists => inner.read_existing()?.ok_or_else(|| {
                        HalError::Key("dpapi key file vanished during concurrent creation".into())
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
            run_blocking_key_io(move || {
                match std::fs::remove_file(inner.key_path()) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(HalError::Key(format!("remove dpapi key: {e}"))),
                }
                Ok(())
            })
            .await
        })
    }
}
