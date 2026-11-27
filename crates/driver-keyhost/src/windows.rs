//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) implementation of [`KeyPort`].
//!
//! Security guarantees:
//! - Enforces non-null `NonNull<u8>` + non-zero `NonZeroUsize` on `DpapiBuffer` before slice creation.
//! - Rejects symlinks and bounds sealed blob reads (`<= 16 KiB`).
//! - Uses staging file + `sync_all()` + `MoveFileExW(MOVEFILE_WRITE_THROUGH)` (no replace) so a
//!   power loss or race can never corrupt or overwrite an existing sealed key.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::num::NonZeroUsize;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{NonNull, null, null_mut};
use std::sync::Mutex;

use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
use zeroize::{Zeroize, Zeroizing};

use crate::{generate_master_key, random_staging_suffix};

const ENTROPY_DOMAIN: &[u8] = b"spacekernel-dpapi-master-key-v1";
const MAX_DPAPI_BLOB_BYTES: u64 = 16 * 1024;
const KEY_FILE_NAME: &str = "master.key.dpapi";

/// Owned non-null, non-empty Windows `LocalAlloc` buffer returned by DPAPI FFI.
/// Zeroizes its contents and calls `LocalFree` exactly once on drop.
struct DpapiBuffer {
    ptr: NonNull<u8>,
    len: NonZeroUsize,
}

impl DpapiBuffer {
    /// SAFETY: `blob` must be the output of a successful `CryptProtectData` or `CryptUnprotectData`
    /// call whose `pbData` (when non-null) is owned via `LocalAlloc` with `cbData` initialized bytes.
    fn from_output(blob: CRYPT_INTEGER_BLOB, empty_err: &str) -> Result<Self, HalError> {
        let Some(ptr) = NonNull::new(blob.pbData) else {
            return Err(HalError::Key(empty_err.into()));
        };
        let len_usize = usize::try_from(blob.cbData).unwrap_or(0);
        let Some(len) = NonZeroUsize::new(len_usize) else {
            #[allow(
                unsafe_code,
                reason = "Free zero-length DPAPI LocalAlloc pointer before returning error"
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
            reason = "Read validated non-null non-empty DPAPI output slice before LocalFree"
        )]
        // SAFETY: `self.ptr` is non-null and points to `self.len.get()` initialized bytes.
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
        // SAFETY: `self.ptr` is non-null and owns `self.len.get()` writable bytes from LocalAlloc.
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

/// Windows DPAPI-sealed installation master key adapter.
pub struct WindowsDpapiKeyPort {
    dir: PathBuf,
    gate: Mutex<()>,
}

impl WindowsDpapiKeyPort {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, HalError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)
            .map_err(|e| HalError::Key(format!("create dpapi dir: {e}")))?;
        Ok(Self {
            dir,
            gate: Mutex::new(()),
        })
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join(KEY_FILE_NAME)
    }
}

fn wide_null_terminated(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
}

fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, HalError> {
    let mut input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plain.len()).map_err(|_| HalError::Key("dpapi len".into()))?,
        pbData: plain.as_ptr().cast_mut(),
    };
    let mut entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ENTROPY_DOMAIN.len())
            .map_err(|_| HalError::Key("dpapi entropy len".into()))?,
        pbData: ENTROPY_DOMAIN.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    #[allow(unsafe_code, reason = "Windows DPAPI CryptProtectData FFI call")]
    // SAFETY: input and entropy point to valid immutable slices for the call duration.
    let ok = unsafe {
        CryptProtectData(
            &mut input,
            null(),
            &mut entropy,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(HalError::Key("CryptProtectData failed".into()));
    }
    let guard = DpapiBuffer::from_output(output, "CryptProtectData returned empty blob")?;
    Ok(guard.as_slice().to_vec())
}

fn dpapi_unprotect(sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, HalError> {
    let mut input = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(sealed.len()).map_err(|_| HalError::Key("dpapi len".into()))?,
        pbData: sealed.as_ptr().cast_mut(),
    };
    let mut entropy = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ENTROPY_DOMAIN.len())
            .map_err(|_| HalError::Key("dpapi entropy len".into()))?,
        pbData: ENTROPY_DOMAIN.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    #[allow(unsafe_code, reason = "Windows DPAPI CryptUnprotectData FFI call")]
    // SAFETY: input and entropy point to valid immutable slices for the call duration.
    let ok = unsafe {
        CryptUnprotectData(
            &mut input,
            null(),
            &mut entropy,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(HalError::Key("CryptUnprotectData failed".into()));
    }
    let guard = DpapiBuffer::from_output(output, "CryptUnprotectData returned empty plaintext")?;
    Ok(Zeroizing::new(guard.as_slice().to_vec()))
}

impl KeyPort for WindowsDpapiKeyPort {
    fn security_tier(&self) -> KeyHostSecurityTier {
        KeyHostSecurityTier::OsKeychain
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        Box::pin(async move {
            let _guard = self
                .gate
                .lock()
                .map_err(|_| HalError::Key("dpapi lock poisoned".into()))?;
            let key_path = self.key_path();
            match std::fs::symlink_metadata(&key_path) {
                Ok(meta) => {
                    if !meta.is_file() || meta.len() > MAX_DPAPI_BLOB_BYTES {
                        return Err(HalError::Key(
                            "refusing symlink or oversized DPAPI key file".into(),
                        ));
                    }
                    let file = File::open(&key_path)
                        .map_err(|e| HalError::Key(format!("open dpapi key: {e}")))?;
                    let mut sealed = Vec::new();
                    file.take(MAX_DPAPI_BLOB_BYTES.saturating_add(1))
                        .read_to_end(&mut sealed)
                        .map_err(|e| HalError::Key(format!("read dpapi key: {e}")))?;
                    if (sealed.len() as u64) > MAX_DPAPI_BLOB_BYTES {
                        return Err(HalError::Key("DPAPI blob exceeded max bounded size".into()));
                    }
                    let plain = dpapi_unprotect(&sealed)?;
                    let arr: [u8; 32] = plain
                        .as_slice()
                        .try_into()
                        .map_err(|_| HalError::Key("corrupt 32B dpapi key".into()))?;
                    return Ok(Zeroizing::new(arr));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(HalError::Key(format!("stat dpapi key: {e}"))),
            }

            let key = generate_master_key()?;
            let sealed = dpapi_protect(&*key)?;
            let staging = self.dir.join(format!(
                ".spacekernel-dpapi-master-key-v1.pending.{}",
                random_staging_suffix()?
            ));
            let mut staged = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&staging)
                .map_err(|e| HalError::Key(format!("create dpapi staging file: {e}")))?;
            let write_res = staged.write_all(&sealed).and_then(|()| staged.sync_all());
            // Always close handle before unlinking on Windows (avoids ERROR_SHARING_VIOLATION).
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
            let moved =
                unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
            if moved == 0 {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of dpapi staging file"
                )]
                let _ = std::fs::remove_file(&staging);
                return Err(HalError::Key(
                    "MoveFileExW no-replace dpapi publish failed".into(),
                ));
            }
            Ok(key)
        })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let _guard = self
                .gate
                .lock()
                .map_err(|_| HalError::Key("dpapi lock poisoned".into()))?;
            match std::fs::remove_file(self.key_path()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(HalError::Key(format!("remove dpapi key: {e}"))),
            }
            Ok(())
        })
    }
}
