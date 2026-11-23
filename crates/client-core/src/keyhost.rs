#[cfg(not(target_arch = "wasm32"))]
mod native {
    use std::fs::File;
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};

    use iroh::SecretKey;
    use peer_workflows::{KeyHostError, KeyHostInteraction, ProtectedStoreKey, StoreKeyHost};
    #[cfg(target_os = "android")]
    use platform_keyhost::AndroidKeystoreKeyHost;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    use platform_keyhost::AppleKeychainKeyHost;
    use platform_keyhost::FileStoreKeyHost;
    #[cfg(target_os = "linux")]
    use platform_keyhost::SecretServiceKeyHost;
    #[cfg(windows)]
    use platform_keyhost::WindowsDpapiKeyHost;
    use protocol_crypto::EntropySource;
    use protocol_types::LocalStoreId;
    use protocol_types::codec::{SchemaVersion, WireValue};
    use replica_kernel::Subject;
    use zeroize::Zeroizing;

    use crate::error::{ClientError, ClientErrorCode};

    pub enum ClientKeyHost {
        #[cfg(target_os = "android")]
        AndroidKeystore(AndroidKeystoreKeyHost),
        #[cfg(target_os = "linux")]
        SecretService(SecretServiceKeyHost),
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        AppleKeychain(AppleKeychainKeyHost),
        #[cfg(windows)]
        WindowsDpapi(WindowsDpapiKeyHost),
        File(FileStoreKeyHost),
    }

    pub fn resolve_key_file_path(data_dir: &Path, key_file: Option<&Path>) -> Option<PathBuf> {
        if let Some(p) = key_file {
            return Some(p.to_path_buf());
        }
        if std::env::var_os("CLIENT_USE_KEY_FILE").is_some_and(|v| v == "1" || v == "true") {
            return Some(data_dir.join("store.key"));
        }
        None
    }

    impl ClientKeyHost {
        pub fn open(data_dir: &Path, key_file: Option<&Path>) -> Result<Self, KeyHostError> {
            match resolve_key_file_path(data_dir, key_file) {
                Some(path) => {
                    if let Some(parent) = path.parent()
                        && !parent.as_os_str().is_empty()
                    {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "approve_target validates the parent directory and reports the canonical KeyHostError"
                        )]
                        let _ = std::fs::create_dir_all(parent);
                    }
                    Ok(Self::File(FileStoreKeyHost::approve_target(path)?))
                }
                None => {
                    #[cfg(target_os = "android")]
                    {
                        Ok(Self::AndroidKeystore(AndroidKeystoreKeyHost::open(
                            data_dir,
                        )?))
                    }
                    #[cfg(target_os = "linux")]
                    {
                        Ok(Self::SecretService(SecretServiceKeyHost::new()))
                    }
                    #[cfg(any(target_os = "macos", target_os = "ios"))]
                    {
                        Ok(Self::AppleKeychain(AppleKeychainKeyHost::open(data_dir)?))
                    }
                    #[cfg(windows)]
                    {
                        Ok(Self::WindowsDpapi(WindowsDpapiKeyHost::open(data_dir)?))
                    }
                    #[cfg(not(any(
                        target_os = "android",
                        target_os = "linux",
                        target_os = "macos",
                        target_os = "ios",
                        windows
                    )))]
                    {
                        Err(KeyHostError::Unavailable)
                    }
                }
            }
        }
    }

    impl StoreKeyHost for ClientKeyHost {
        fn provision(
            &mut self,
            store: LocalStoreId,
            interaction: KeyHostInteraction,
            entropy: &mut impl EntropySource,
        ) -> Result<ProtectedStoreKey, KeyHostError> {
            match self {
                #[cfg(target_os = "android")]
                Self::AndroidKeystore(h) => h.provision(store, interaction, entropy),
                #[cfg(target_os = "linux")]
                Self::SecretService(h) => h.provision(store, interaction, entropy),
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                Self::AppleKeychain(h) => h.provision(store, interaction, entropy),
                #[cfg(windows)]
                Self::WindowsDpapi(h) => h.provision(store, interaction, entropy),
                Self::File(h) => h.provision(store, interaction, entropy),
            }
        }

        fn unseal(
            &mut self,
            store: LocalStoreId,
            interaction: KeyHostInteraction,
        ) -> Result<ProtectedStoreKey, KeyHostError> {
            match self {
                #[cfg(target_os = "android")]
                Self::AndroidKeystore(h) => h.unseal(store, interaction),
                #[cfg(target_os = "linux")]
                Self::SecretService(h) => h.unseal(store, interaction),
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                Self::AppleKeychain(h) => h.unseal(store, interaction),
                #[cfg(windows)]
                Self::WindowsDpapi(h) => h.unseal(store, interaction),
                Self::File(h) => h.unseal(store, interaction),
            }
        }
    }

    impl ClientKeyHost {
        pub fn delete(&mut self, store: LocalStoreId) -> Result<(), KeyHostError> {
            match self {
                #[cfg(target_os = "android")]
                Self::AndroidKeystore(h) => h.delete(store),
                #[cfg(target_os = "linux")]
                Self::SecretService(h) => h.delete(store),
                #[cfg(any(target_os = "macos", target_os = "ios"))]
                Self::AppleKeychain(h) => h.delete(store),
                #[cfg(windows)]
                Self::WindowsDpapi(h) => h.delete(store),
                Self::File(h) => h.delete(store),
            }
        }
    }

    pub fn delete_store_key(
        data_dir: &Path,
        key_file: Option<&Path>,
        store_id: Option<LocalStoreId>,
    ) -> Result<(), ClientError> {
        let resolved_key_file = resolve_key_file_path(data_dir, key_file);
        if let Some(store) = store_id {
            let mut host = ClientKeyHost::open(data_dir, key_file)
                .map_err(|err| ClientError::key_host("open key host for delete", &err))?;
            return host
                .delete(store)
                .map_err(|err| ClientError::key_host("delete store key", &err));
        }
        if let Some(path) = resolved_key_file {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("remove key file {}: {err}", path.display()),
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn load_or_create_endpoint_key(
        data_dir: &Path,
        entropy: &mut impl EntropySource,
    ) -> Result<SecretKey, ClientError> {
        std::fs::create_dir_all(data_dir).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("create data-dir: {e}"),
            )
        })?;
        let leaf = std::ffi::OsStr::new("endpoint.key");

        if let Some(bytes) = read_fixed_secret(data_dir, leaf, 32)? {
            let mut raw = Zeroizing::new([0_u8; 32]);
            raw.copy_from_slice(&bytes);
            return Ok(SecretKey::from_bytes(&raw));
        }

        let mut raw = Zeroizing::new([0_u8; 32]);
        entropy
            .fill_256_bits(&mut raw)
            .map_err(|_| ClientError::internal("OS entropy unavailable"))?;
        write_secret_atomic(data_dir, leaf, &*raw)?;
        Ok(SecretKey::from_bytes(&raw))
    }

    pub fn load_subject_hint(data_dir: &Path) -> Result<Option<Subject>, ClientError> {
        let path = data_dir.join("subject.bin");
        let meta = match path.symlink_metadata() {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("stat subject hint: {err}"),
                ));
            }
        };
        if !meta.is_file() {
            return Err(ClientError::new(
                ClientErrorCode::StorageCorrupt,
                "insecure subject hint file type",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o077 != 0 {
                return Err(ClientError::new(
                    ClientErrorCode::StorageCorrupt,
                    "insecure subject hint file mode",
                ));
            }
        }
        let mut file = File::open(&path).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("open subject hint: {e}"),
            )
        })?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("read subject hint: {e}"),
            )
        })?;
        let mut dec = protocol_types::codec::Decoder::new(&buf);
        dec.array(2).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!("decode subject hint: {e:?}"),
            )
        })?;
        SchemaVersion::decode(&mut dec).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!("decode subject hint: {e:?}"),
            )
        })?;
        Subject::decode(&mut dec).map(Some).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!("decode subject: {e:?}"),
            )
        })
    }

    pub fn save_subject_hint(data_dir: &Path, subject: Subject) -> Result<bool, ClientError> {
        if matches!(load_subject_hint(data_dir), Ok(Some(existing)) if existing == subject) {
            return Ok(false);
        }
        let leaf = std::ffi::OsStr::new("subject.bin");
        let mut enc = protocol_types::codec::Encoder::default();
        enc.array(2);
        SchemaVersion.encode(&mut enc);
        subject.encode(&mut enc);
        let bytes = enc.into_bytes();
        write_secret_atomic(data_dir, leaf, &bytes)?;
        Ok(true)
    }

    #[cfg(unix)]
    fn read_fixed_secret(
        data_dir: &Path,
        leaf: &std::ffi::OsStr,
        expected_len: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ClientError> {
        use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat};
        use std::os::unix::fs::MetadataExt;

        let parent = File::open(data_dir).map_err(|e| {
            ClientError::new(ClientErrorCode::StorageError, format!("open data-dir: {e}"))
        })?;
        let meta = match statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(m) => m,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(err) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("stat secret file: {err}"),
                ));
            }
        };
        if FileType::from_raw_mode(meta.st_mode) != FileType::RegularFile
            || meta.st_mode & 0o077 != 0
        {
            return Err(ClientError::new(
                ClientErrorCode::StorageCorrupt,
                "refusing insecure secret file permissions or symlink",
            ));
        }
        let mut file = File::from(
            openat(
                &parent,
                leaf,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("open secret file: {e}"),
                )
            })?,
        );
        let fmeta = file.metadata().map_err(|e| {
            ClientError::new(ClientErrorCode::StorageError, format!("metadata: {e}"))
        })?;
        if fmeta.dev() != meta.st_dev || fmeta.ino() != meta.st_ino {
            return Err(ClientError::new(
                ClientErrorCode::Conflict,
                "secret file raced during open",
            ));
        }
        if fmeta.len() != expected_len as u64 {
            return Err(ClientError::new(
                ClientErrorCode::StorageCorrupt,
                "unexpected secret file length",
            ));
        }
        let mut buf = Zeroizing::new(vec![0_u8; expected_len]);
        file.read_exact(&mut buf).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("read secret file: {e}"),
            )
        })?;
        Ok(Some(buf))
    }

    #[cfg(not(unix))]
    fn read_fixed_secret(
        data_dir: &Path,
        leaf: &std::ffi::OsStr,
        expected_len: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, ClientError> {
        let path = data_dir.join(leaf);
        let meta = match path.symlink_metadata() {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("stat secret file: {err}"),
                ));
            }
        };
        if !meta.is_file() || meta.len() != expected_len as u64 {
            return Err(ClientError::new(
                ClientErrorCode::StorageCorrupt,
                "unexpected secret file type or length",
            ));
        }
        let mut file = File::open(&path).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("open secret file: {e}"),
            )
        })?;
        let mut buf = Zeroizing::new(vec![0_u8; expected_len]);
        file.read_exact(&mut buf).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("read secret file: {e}"),
            )
        })?;
        Ok(Some(buf))
    }

    #[cfg(unix)]
    pub(crate) fn write_secret_atomic(
        data_dir: &Path,
        leaf: &std::ffi::OsStr,
        bytes: &[u8],
    ) -> Result<(), ClientError> {
        use rustix::fs::{AtFlags, Mode, OFlags, openat, renameat, unlinkat};

        let parent = File::open(data_dir).map_err(|e| {
            ClientError::new(ClientErrorCode::StorageError, format!("open data-dir: {e}"))
        })?;
        let mut tmp_name = leaf.to_os_string();
        tmp_name.push(".tmp");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "stale staging file may not exist before atomic openat(O_CREAT|O_EXCL)"
        )]
        let _ = unlinkat(&parent, &tmp_name, AtFlags::empty());
        let mut tmp = File::from(
            openat(
                &parent,
                &tmp_name,
                OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("create secret staging file: {e}"),
                )
            })?,
        );
        tmp.write_all(bytes).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("write secret staging file: {e}"),
            )
        })?;
        tmp.sync_all().map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("fsync secret staging file: {e}"),
            )
        })?;
        renameat(&parent, &tmp_name, &parent, leaf).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("publish secret file: {e}"),
            )
        })?;
        parent.sync_all().map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("fsync data dir: {e}"),
            )
        })?;
        Ok(())
    }

    #[cfg(not(unix))]
    pub(crate) fn write_secret_atomic(
        data_dir: &Path,
        leaf: &std::ffi::OsStr,
        bytes: &[u8],
    ) -> Result<(), ClientError> {
        use std::fs::OpenOptions;

        let target = data_dir.join(leaf);
        let mut tmp_name = leaf.to_os_string();
        tmp_name.push(".tmp");
        let tmp_path = data_dir.join(tmp_name);
        let _ = std::fs::remove_file(&tmp_path);
        let mut tmp = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&tmp_path)
            .map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("create secret staging file: {e}"),
                )
            })?;
        tmp.write_all(bytes).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("write secret staging file: {e}"),
            )
        })?;
        tmp.sync_all().map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("fsync secret staging file: {e}"),
            )
        })?;
        drop(tmp);
        std::fs::rename(&tmp_path, &target).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("publish secret file: {e}"),
            )
        })?;
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use native::write_secret_atomic;
#[cfg(not(target_arch = "wasm32"))]
pub use native::{
    ClientKeyHost, delete_store_key, load_or_create_endpoint_key, load_subject_hint,
    resolve_key_file_path, save_subject_hint,
};

#[cfg(target_arch = "wasm32")]
mod wasm_host {
    use iroh::SecretKey;
    use local_repository::wasm as repo_wasm;
    use peer_workflows::{KeyHostError, KeyHostInteraction, ProtectedStoreKey, StoreKeyHost};
    pub use platform_keyhost::wasm::KeyHostInitializationState;
    use platform_keyhost::wasm::inspect_store_key_host_for_initialization;
    use platform_keyhost::{WebStoreKeyHost, flush_store_key_host, open_store_key_host};
    use protocol_crypto::EntropySource;
    use protocol_types::LocalStoreId;
    use protocol_types::codec::{SchemaVersion, WireValue};
    use replica_kernel::Subject;
    use zeroize::Zeroizing;

    use crate::error::{ClientError, ClientErrorCode};

    pub type ClientKeyHost = WebStoreKeyHost;

    pub fn load_or_create_endpoint_key(
        namespace: &str,
        entropy: &mut impl EntropySource,
    ) -> Result<SecretKey, ClientError> {
        if let Some(bytes) = repo_wasm::get_meta(namespace, "endpoint.key")
            .map_err(|e| ClientError::repository("read endpoint key", e))?
        {
            if bytes.len() != 32 {
                return Err(ClientError::new(
                    ClientErrorCode::StorageCorrupt,
                    "unexpected endpoint key length",
                ));
            }
            let mut raw = Zeroizing::new([0_u8; 32]);
            raw.copy_from_slice(&bytes);
            return Ok(SecretKey::from_bytes(&raw));
        }
        let mut raw = Zeroizing::new([0_u8; 32]);
        entropy
            .fill_256_bits(&mut raw)
            .map_err(|_| ClientError::internal("OS entropy unavailable"))?;
        repo_wasm::put_meta(namespace, "endpoint.key", &*raw)
            .map_err(|e| ClientError::repository("persist endpoint key", e))?;
        Ok(SecretKey::from_bytes(&raw))
    }

    pub fn load_subject_hint(namespace: &str) -> Result<Option<Subject>, ClientError> {
        let Some(buf) = repo_wasm::get_meta(namespace, "subject.bin")
            .map_err(|e| ClientError::repository("read subject hint", e))?
        else {
            return Ok(None);
        };
        let mut dec = protocol_types::codec::Decoder::new(&buf);
        dec.array(2).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!("decode subject hint: {e:?}"),
            )
        })?;
        SchemaVersion::decode(&mut dec).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!("decode subject hint: {e:?}"),
            )
        })?;
        Subject::decode(&mut dec).map(Some).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!("decode subject: {e:?}"),
            )
        })
    }

    pub fn save_subject_hint(namespace: &str, subject: Subject) -> Result<bool, ClientError> {
        if matches!(load_subject_hint(namespace), Ok(Some(existing)) if existing == subject) {
            return Ok(false);
        }
        let mut enc = protocol_types::codec::Encoder::default();
        enc.array(2);
        SchemaVersion.encode(&mut enc);
        subject.encode(&mut enc);
        let bytes = enc.into_bytes();
        repo_wasm::put_meta(namespace, "subject.bin", &bytes)
            .map_err(|e| ClientError::repository("persist subject hint", e))?;
        Ok(true)
    }

    pub async fn open_client_key_host(
        namespace: &str,
        _key_file: Option<&str>,
    ) -> Result<ClientKeyHost, KeyHostError> {
        open_store_key_host(namespace).await?;
        Ok(WebStoreKeyHost::open(namespace))
    }

    pub async fn inspect_client_key_host_for_initialization(
        namespace: &str,
    ) -> Result<KeyHostInitializationState, KeyHostError> {
        inspect_store_key_host_for_initialization(namespace).await
    }

    pub async fn flush_client_key_host(namespace: &str) -> Result<(), KeyHostError> {
        flush_store_key_host(namespace).await
    }

    #[allow(
        dead_code,
        reason = "compile-time trait-bound assertion that ClientKeyHost implements StoreKeyHost"
    )]
    fn _assert_store_key_host(
        host: &mut ClientKeyHost,
        store: LocalStoreId,
        entropy: &mut impl EntropySource,
    ) -> Result<ProtectedStoreKey, KeyHostError> {
        host.provision(store, KeyHostInteraction::UserInitiated, entropy)
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm_host::{
    ClientKeyHost, KeyHostInitializationState, flush_client_key_host,
    inspect_client_key_host_for_initialization, load_or_create_endpoint_key, load_subject_hint,
    open_client_key_host, save_subject_hint,
};
