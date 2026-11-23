use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use local_repository::{RepositoryError, WriterLock};
use protocol_crypto::{
    EntropySource, KeyHostError, KeyHostInteraction, LocalStoreKey, ProtectedStoreKey, StoreKeyHost,
};
use protocol_types::LocalStoreId;
use windows_sys::Win32::Foundation::{
    CRYPT_E_BAD_MSG, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_CANCELLED, ERROR_FILE_EXISTS,
    ERROR_INVALID_DATA, ERROR_INVALID_FUNCTION, ERROR_LOGON_FAILURE, ERROR_NO_SUCH_LOGON_SESSION,
    ERROR_NOT_SUPPORTED, GetLastError, LocalFree, NTE_BAD_DATA, NTE_BAD_KEY_STATE, NTE_BAD_KEYSET,
    NTE_SILENT_CONTEXT, NTE_USER_CANCELLED,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
use zeroize::{Zeroize, Zeroizing};

use crate::secret;

const MAX_DPAPI_BLOB_LEN: u64 = 16 * 1024;
const ENTROPY_DOMAIN: &[u8] = b"noosalt-dpapi-store-key-v1";

struct DpapiBuffer {
    ptr: *mut u8,
    len: usize,
}

impl Drop for DpapiBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            #[allow(
                unsafe_code,
                reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
            )]
            // SAFETY: `self.ptr` and `self.len` come directly from a successful
            // CryptProtectData or CryptUnprotectData output CRYPT_INTEGER_BLOB.
            unsafe {
                std::slice::from_raw_parts_mut(self.ptr, self.len).zeroize();
            }
            #[allow(
                unsafe_code,
                reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
            )]
            // SAFETY: `self.ptr` was allocated by LocalAlloc and is freed once on Drop.
            unsafe {
                LocalFree(self.ptr.cast());
            }
        }
    }
}

/// Windows DPAPI store-key adapter binding sealed local store keys to the
/// current OS user account via `CryptProtectData` / `CryptUnprotectData`.
pub struct WindowsDpapiKeyHost {
    path: PathBuf,
    staging: PathBuf,
    writer: WriterLock,
}

impl WindowsDpapiKeyHost {
    pub fn open(namespace_dir: impl AsRef<Path>) -> Result<Self, KeyHostError> {
        let dir = namespace_dir
            .as_ref()
            .canonicalize()
            .map_err(|_| KeyHostError::Unavailable)?;
        let path = dir.join("store.key.dpapi");
        let staging = dir.join(".noosalt-dpapi-keyhost-v1.pending");
        let writer = WriterLock::acquire(dir.join(".noosalt-dpapi-keyhost-v1.writer"))
            .map_err(map_writer_error)?;
        Ok(Self {
            path,
            staging,
            writer,
        })
    }

    pub fn delete(&mut self, _store: LocalStoreId) -> Result<(), KeyHostError> {
        self.writer.check().map_err(map_writer_error)?;
        for target in [&self.staging, &self.path] {
            match std::fs::remove_file(target) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(KeyHostError::Unavailable),
            }
        }
        Ok(())
    }
}

impl StoreKeyHost for WindowsDpapiKeyHost {
    fn provision(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        self.writer.check().map_err(map_writer_error)?;
        if let Some(blob) = read_blob(&self.path)? {
            let plain = dpapi_unprotect(store, &blob, interaction)?;
            let key = secret::decode(store, &plain)?;
            if let Some(staged_blob) = read_blob(&self.staging)? {
                if !staged_blob.is_empty() {
                    let staged_plain = dpapi_unprotect(store, &staged_blob, interaction)
                        .map_err(|_| KeyHostError::Ambiguous)?;
                    let staged_key = secret::decode(store, &staged_plain)
                        .map_err(|_| KeyHostError::Ambiguous)?;
                    if !secret::same(&key, &staged_key) {
                        return Err(KeyHostError::Ambiguous);
                    }
                }
                std::fs::remove_file(&self.staging).map_err(|_| KeyHostError::OutcomeUnknown)?;
            }
            return Ok(ProtectedStoreKey::system_software(store, key));
        }

        if let Some(staged_blob) = read_blob(&self.staging)? {
            if staged_blob.is_empty() {
                std::fs::remove_file(&self.staging).map_err(|_| KeyHostError::OutcomeUnknown)?;
            } else {
                let plain = dpapi_unprotect(store, &staged_blob, interaction)?;
                let expected = secret::decode(store, &plain)?;
                publish_staging(&self.staging, &self.path, store, &expected, interaction)?;
                let saved = read_blob(&self.path)?.ok_or(KeyHostError::OutcomeUnknown)?;
                let restored_plain = dpapi_unprotect(store, &saved, interaction)?;
                let restored = secret::decode(store, &restored_plain)?;
                if !secret::same(&expected, &restored) {
                    return Err(KeyHostError::InvalidKey);
                }
                return Ok(ProtectedStoreKey::system_software(store, restored));
            }
        }

        if interaction == KeyHostInteraction::NonInteractive {
            return Err(KeyHostError::InteractionRequired);
        }

        let key = LocalStoreKey::generate(entropy).map_err(|_| KeyHostError::EntropyUnavailable)?;
        let payload = secret::encode(store, &key);
        let protected = dpapi_protect(store, &payload, interaction)?;
        let mut staged = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&self.staging)
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::AlreadyExists {
                    KeyHostError::Ambiguous
                } else {
                    KeyHostError::Unavailable
                }
            })?;
        if staged.write_all(&protected).is_err() || staged.sync_all().is_err() {
            drop(staged);
            let _ = std::fs::remove_file(&self.staging);
            return Err(KeyHostError::OutcomeUnknown);
        }
        drop(staged);

        publish_staging(&self.staging, &self.path, store, &key, interaction)?;
        let saved = read_blob(&self.path)?.ok_or(KeyHostError::OutcomeUnknown)?;
        let restored_plain = dpapi_unprotect(store, &saved, interaction)?;
        let restored = secret::decode(store, &restored_plain)?;
        if !secret::same(&key, &restored) {
            return Err(KeyHostError::InvalidKey);
        }
        Ok(ProtectedStoreKey::system_software(store, restored))
    }

    fn unseal(
        &mut self,
        store: LocalStoreId,
        interaction: KeyHostInteraction,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        self.writer.check().map_err(map_writer_error)?;
        if let Some(blob) = read_blob(&self.path)? {
            let plain = dpapi_unprotect(store, &blob, interaction)?;
            let key = secret::decode(store, &plain)?;
            return Ok(ProtectedStoreKey::system_software(store, key));
        }
        if let Some(staged_blob) = read_blob(&self.staging)?
            && !staged_blob.is_empty()
        {
            return Err(KeyHostError::OutcomeUnknown);
        }
        Err(KeyHostError::UnknownKey)
    }
}

fn build_entropy(store: LocalStoreId) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENTROPY_DOMAIN.len() + 32);
    out.extend_from_slice(ENTROPY_DOMAIN);
    out.extend_from_slice(store.as_bytes());
    out
}

fn dpapi_protect(
    store: LocalStoreId,
    plaintext: &[u8],
    interaction: KeyHostInteraction,
) -> Result<Vec<u8>, KeyHostError> {
    let entropy = build_entropy(store);
    let in_len = u32::try_from(plaintext.len()).map_err(|_| KeyHostError::InvalidKey)?;
    let ent_len = u32::try_from(entropy.len()).map_err(|_| KeyHostError::InvalidKey)?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: in_len,
        pbData: plaintext.as_ptr().cast_mut(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: ent_len,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let flags = match interaction {
        KeyHostInteraction::NonInteractive => CRYPTPROTECT_UI_FORBIDDEN,
        KeyHostInteraction::UserInitiated => 0,
    };

    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: `in_blob` and `entropy_blob` reference immutable valid slices for
    // the duration of this synchronous FFI call; `out_blob` receives a LocalAlloc
    // buffer owned and freed by `DpapiBuffer`.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            null(),
            &entropy_blob,
            null(),
            null(),
            flags,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        #[allow(
            unsafe_code,
            reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
        )]
        // SAFETY: Reads thread-local Win32 last error set by CryptProtectData.
        let code = unsafe { GetLastError() };
        return Err(map_dpapi_error(code));
    }
    let guard = DpapiBuffer {
        ptr: out_blob.pbData,
        len: out_blob.cbData as usize,
    };
    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: `guard.ptr` is valid for `guard.len` bytes until `guard` drops.
    let bytes = unsafe { std::slice::from_raw_parts(guard.ptr, guard.len) }.to_vec();
    drop(guard);
    Ok(bytes)
}

fn dpapi_unprotect(
    store: LocalStoreId,
    ciphertext: &[u8],
    interaction: KeyHostInteraction,
) -> Result<Zeroizing<Vec<u8>>, KeyHostError> {
    let entropy = build_entropy(store);
    let in_len = u32::try_from(ciphertext.len()).map_err(|_| KeyHostError::InvalidKey)?;
    let ent_len = u32::try_from(entropy.len()).map_err(|_| KeyHostError::InvalidKey)?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: in_len,
        pbData: ciphertext.as_ptr().cast_mut(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: ent_len,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: null_mut(),
    };
    let flags = match interaction {
        KeyHostInteraction::NonInteractive => CRYPTPROTECT_UI_FORBIDDEN,
        KeyHostInteraction::UserInitiated => 0,
    };

    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: `in_blob` and `entropy_blob` reference immutable valid slices for
    // this synchronous FFI call; `out_blob` receives a LocalAlloc plaintext buffer
    // wiped and freed by `DpapiBuffer`.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            null_mut(),
            &entropy_blob,
            null(),
            null(),
            flags,
            &mut out_blob,
        )
    };
    if ok == 0 || out_blob.pbData.is_null() {
        #[allow(
            unsafe_code,
            reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
        )]
        // SAFETY: Reads thread-local Win32 last error set by CryptUnprotectData.
        let code = unsafe { GetLastError() };
        return Err(map_dpapi_error(code));
    }
    let guard = DpapiBuffer {
        ptr: out_blob.pbData,
        len: out_blob.cbData as usize,
    };
    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: `guard.ptr` is valid for `guard.len` bytes until `guard` drops.
    let plain =
        Zeroizing::new(unsafe { std::slice::from_raw_parts(guard.ptr, guard.len) }.to_vec());
    drop(guard);
    Ok(plain)
}

fn map_dpapi_error(code: u32) -> KeyHostError {
    const NTE_SILENT_U32: u32 = NTE_SILENT_CONTEXT as u32;
    const NTE_USER_CANCELLED_U32: u32 = NTE_USER_CANCELLED as u32;
    const NTE_BAD_KEY_STATE_U32: u32 = NTE_BAD_KEY_STATE as u32;
    const NTE_BAD_DATA_U32: u32 = NTE_BAD_DATA as u32;
    const NTE_BAD_KEYSET_U32: u32 = NTE_BAD_KEYSET as u32;
    const CRYPT_E_BAD_MSG_U32: u32 = CRYPT_E_BAD_MSG as u32;

    match code {
        ERROR_CANCELLED | NTE_USER_CANCELLED_U32 => KeyHostError::Cancelled,
        NTE_SILENT_U32 => KeyHostError::InteractionRequired,
        ERROR_LOGON_FAILURE
        | ERROR_NO_SUCH_LOGON_SESSION
        | NTE_BAD_KEY_STATE_U32
        | ERROR_ACCESS_DENIED => KeyHostError::Locked,
        ERROR_INVALID_DATA | NTE_BAD_DATA_U32 | CRYPT_E_BAD_MSG_U32 | NTE_BAD_KEYSET_U32 => {
            KeyHostError::InvalidKey
        }
        ERROR_NOT_SUPPORTED => KeyHostError::UnsupportedProtection,
        _ => KeyHostError::Unavailable,
    }
}

fn publish_staging(
    staging: &Path,
    path: &Path,
    store: LocalStoreId,
    expected: &LocalStoreKey,
    interaction: KeyHostInteraction,
) -> Result<(), KeyHostError> {
    let publish_res = match std::fs::hard_link(staging, path) {
        Ok(()) => {
            let _ = std::fs::remove_file(staging);
            Ok(())
        }
        Err(err)
            if err.kind() == std::io::ErrorKind::Unsupported
                || matches!(
                    err.raw_os_error(),
                    Some(x) if x == ERROR_INVALID_FUNCTION as i32 || x == ERROR_NOT_SUPPORTED as i32
                ) =>
        {
            move_file_no_replace(staging, path)
        }
        Err(err) => Err(err),
    };
    match publish_res {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = read_blob(path)?.ok_or(KeyHostError::OutcomeUnknown)?;
            let plain = dpapi_unprotect(store, &existing, interaction)?;
            let restored = secret::decode(store, &plain)?;
            if !secret::same(expected, &restored) {
                return Err(KeyHostError::InvalidKey);
            }
            let _ = std::fs::remove_file(staging);
            Ok(())
        }
        Err(_) => Err(KeyHostError::OutcomeUnknown),
    }
}

fn move_file_no_replace(staging: &Path, path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    let src: Vec<u16> = staging
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: `src` and `dst` are valid NUL-terminated UTF-16 paths for MoveFileExW;
    // omitting MOVEFILE_REPLACE_EXISTING fails if `dst` already exists.
    let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if ok != 0 {
        return Ok(());
    }
    #[allow(
        unsafe_code,
        reason = "FFI call to OS keystore / filesystem API with documented SAFETY invariants"
    )]
    // SAFETY: Reads thread-local Win32 last error set by MoveFileExW.
    let code = unsafe { GetLastError() };
    if code == ERROR_ALREADY_EXISTS || code == ERROR_FILE_EXISTS {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "destination key file already exists",
        ));
    }
    Err(std::io::Error::from_raw_os_error(code as i32))
}

fn read_blob(path: &Path) -> Result<Option<Vec<u8>>, KeyHostError> {
    let meta = match path.symlink_metadata() {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(KeyHostError::Unavailable),
    };
    if !meta.is_file() {
        return Err(KeyHostError::UnsupportedProtection);
    }
    if meta.len() > MAX_DPAPI_BLOB_LEN {
        return Err(KeyHostError::InvalidKey);
    }
    let mut file = File::open(path).map_err(|_| KeyHostError::Unavailable)?;
    let mut bytes = vec![0_u8; meta.len() as usize];
    file.read_exact(&mut bytes)
        .map_err(|_| KeyHostError::Unavailable)?;
    Ok(Some(bytes))
}

fn map_writer_error(error: RepositoryError) -> KeyHostError {
    match error {
        RepositoryError::Busy => KeyHostError::Busy,
        RepositoryError::Corrupt => KeyHostError::InvalidKey,
        RepositoryError::OutcomeUnknown => KeyHostError::OutcomeUnknown,
        _ => KeyHostError::Unavailable,
    }
}
