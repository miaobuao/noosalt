//! Windows DPAPI (`CryptProtectData` / `CryptUnprotectData`) implementation of [`KeyPort`].
//!
//! Security guarantees:
//! - Checks non-null `output.pbData` before forming any slice.
//! - Rejects symlinks and bounds sealed blob reads (`<= 16 KiB`).
//! - Uses staging file + `sync_all()` + `MoveFileExW(MOVEFILE_WRITE_THROUGH)` (no replace) so a
//!   power loss or race can never corrupt or overwrite an existing sealed key.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use node_substrate::hal::{HalError, HalFuture, KeyHostSecurityTier, KeyPort};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
use zeroize::{Zeroize, Zeroizing};

use crate::{generate_master_key, random_staging_suffix};

const ENTROPY_DOMAIN: &[u8] = b"noosalt-dpapi-master-key-v1";
const MAX_DPAPI_BLOB_BYTES: u64 = 16 * 1024;

struct DpapiBuffer {
    ptr: *mut u8,
    len: usize,
}

impl Drop for DpapiBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            #[allow(
                unsafe_code,
                reason = "Windows DPAPI output buffer must be zeroized and freed via LocalFree"
            )]
            // SAFETY: `self.ptr` and `self.len` came from CryptProtectData/CryptUnprotectData.
            unsafe {
                if self.len > 0 {
                    std::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
                }
            }
            #[allow(
                unsafe_code,
                reason = "Windows DPAPI output buffer was allocated by LocalAlloc"
            )]
            // SAFETY: `self.ptr` is non-null and freed exactly once on Drop.
            unsafe {
                LocalFree(self.ptr.cast());
            }
        }
    }
}

/// Windows DPAPI-sealed installation master key adapter.
pub struct WindowsDpapiKeyPort {
    dir: PathBuf,
    path: PathBuf,
    gate: Mutex<()>,
}

impl WindowsDpapiKeyPort {
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, HalError> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)
            .map_err(|e| HalError::Key(format!("create dpapi dir: {e}")))?;
        Ok(Self {
            path: dir.join("master.key.dpapi"),
            dir,
            gate: Mutex::new(()),
        })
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
    if ok == 0 || output.pbData.is_null() {
        return Err(HalError::Key("CryptProtectData failed".into()));
    }
    let guard = DpapiBuffer {
        ptr: output.pbData,
        len: usize::try_from(output.cbData).map_err(|_| HalError::Key("dpapi out len".into()))?,
    };
    if guard.len == 0 {
        return Err(HalError::Key("CryptProtectData returned empty blob".into()));
    }
    #[allow(unsafe_code, reason = "Copy DPAPI sealed output before LocalFree")]
    // SAFETY: `guard.ptr` is non-null and points to `guard.len` initialized bytes from CryptProtectData.
    let sealed = unsafe { std::slice::from_raw_parts(guard.ptr, guard.len).to_vec() };
    Ok(sealed)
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
            null_mut(),
            &mut entropy,
            null_mut(),
            null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    if ok == 0 || output.pbData.is_null() {
        return Err(HalError::Key("CryptUnprotectData failed".into()));
    }
    let guard = DpapiBuffer {
        ptr: output.pbData,
        len: usize::try_from(output.cbData).map_err(|_| HalError::Key("dpapi out len".into()))?,
    };
    if guard.len == 0 {
        return Err(HalError::Key(
            "CryptUnprotectData returned empty plaintext".into(),
        ));
    }
    #[allow(
        unsafe_code,
        reason = "Copy DPAPI plaintext output before zeroizing LocalFree"
    )]
    // SAFETY: `guard.ptr` is non-null and points to `guard.len` initialized bytes from CryptUnprotectData.
    let plain = unsafe { std::slice::from_raw_parts(guard.ptr, guard.len).to_vec() };
    Ok(Zeroizing::new(plain))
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
            match std::fs::symlink_metadata(&self.path) {
                Ok(meta) => {
                    if !meta.is_file() || meta.len() > MAX_DPAPI_BLOB_BYTES {
                        return Err(HalError::Key(
                            "refusing symlink or oversized DPAPI key file".into(),
                        ));
                    }
                    let file = File::open(&self.path)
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
                ".noosalt-dpapi-master-key-v1.pending.{}",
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
            let dst_w = wide_null_terminated(&self.path);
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
            match std::fs::remove_file(&self.path) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(HalError::Key(format!("remove dpapi key: {e}"))),
            }
            Ok(())
        })
    }
}
