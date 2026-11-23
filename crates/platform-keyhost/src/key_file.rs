#[cfg(unix)]
mod platform {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    use local_repository::WriterLock;
    use protocol_crypto::{
        EntropySource, KeyHostError, KeyHostInteraction, LocalStoreKey, ProtectedStoreKey,
        StoreKeyHost,
    };
    use protocol_types::LocalStoreId;
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat, unlinkat};
    use zeroize::Zeroizing;

    use crate::secret::{self, map_writer_error};

    const MAX_PAYLOAD_LEN: u64 = 256;

    /// Explicitly operator-approved local key file using `0o600` non-following file
    /// descriptors and an exclusive writer lock. Never used as a silent fallback.
    pub struct FileStoreKeyHost {
        path_name: OsString,
        staging_name: OsString,
        parent_path: PathBuf,
        parent: File,
        writer: WriterLock,
    }

    impl FileStoreKeyHost {
        /// Approve an explicit key-file target in an existing operator-chosen
        /// directory. Fails closed if the parent directory is missing or locked by
        /// another live writer.
        pub fn approve_target(path: impl AsRef<Path>) -> Result<Self, KeyHostError> {
            let path = path.as_ref();
            let name = path.file_name().ok_or(KeyHostError::InvalidKey)?;
            let parent_path = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()
                .map_err(|_| KeyHostError::Unavailable)?;
            let path_name = name.to_os_string();
            let mut staging_name = name.to_os_string();
            staging_name.push(".noosalt-store-key-v1.pending");
            let mut writer_name = name.to_os_string();
            writer_name.push(".noosalt-store-key-v1.writer");
            let writer =
                WriterLock::acquire(parent_path.join(writer_name)).map_err(map_writer_error)?;
            let parent = File::open(&parent_path).map_err(|_| KeyHostError::Unavailable)?;
            Ok(Self {
                path_name,
                staging_name,
                parent_path,
                parent,
                writer,
            })
        }

        fn check_namespace(&self) -> Result<(), KeyHostError> {
            self.writer.check().map_err(map_writer_error)?;
            let current =
                std::fs::metadata(&self.parent_path).map_err(|_| KeyHostError::InvalidKey)?;
            let held = self
                .parent
                .metadata()
                .map_err(|_| KeyHostError::Unavailable)?;
            if !current.is_dir() || current.dev() != held.dev() || current.ino() != held.ino() {
                return Err(KeyHostError::InvalidKey);
            }
            Ok(())
        }

        fn publish_staged(&self, staged_file: &File) -> Result<Zeroizing<Vec<u8>>, KeyHostError> {
            staged_file
                .sync_all()
                .map_err(|_| KeyHostError::OutcomeUnknown)?;
            self.parent
                .sync_all()
                .map_err(|_| KeyHostError::OutcomeUnknown)?;
            check_file(&self.parent, staged_file, self.staging_name.as_os_str())?;
            #[cfg(any(target_vendor = "apple", target_os = "android", target_os = "redox"))]
            {
                rustix::fs::renameat_with(
                    &self.parent,
                    self.staging_name.as_os_str(),
                    &self.parent,
                    self.path_name.as_os_str(),
                    rustix::fs::RenameFlags::NOREPLACE,
                )
                .map_err(|err| {
                    if err == rustix::io::Errno::EXIST {
                        KeyHostError::Ambiguous
                    } else {
                        KeyHostError::OutcomeUnknown
                    }
                })?;
            }
            #[cfg(not(any(target_vendor = "apple", target_os = "android", target_os = "redox")))]
            {
                rustix::fs::linkat(
                    &self.parent,
                    self.staging_name.as_os_str(),
                    &self.parent,
                    self.path_name.as_os_str(),
                    AtFlags::empty(),
                )
                .map_err(|_| KeyHostError::OutcomeUnknown)?;
                unlinkat(
                    &self.parent,
                    self.staging_name.as_os_str(),
                    AtFlags::empty(),
                )
                .map_err(|_| KeyHostError::OutcomeUnknown)?;
            }
            self.parent
                .sync_all()
                .map_err(|_| KeyHostError::OutcomeUnknown)?;
            let (published_file, bytes) =
                read_secret_file(&self.parent, self.path_name.as_os_str())?
                    .ok_or(KeyHostError::OutcomeUnknown)?;
            if published_file.metadata().map_err(unavailable)?.nlink() != 1 {
                return Err(KeyHostError::InvalidKey);
            }
            published_file
                .sync_all()
                .map_err(|_| KeyHostError::OutcomeUnknown)?;
            Ok(bytes)
        }

        pub fn delete(&mut self, _store: LocalStoreId) -> Result<(), KeyHostError> {
            self.check_namespace()?;
            for target in [self.staging_name.as_os_str(), self.path_name.as_os_str()] {
                match unlinkat(&self.parent, target, AtFlags::empty()) {
                    Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                    Err(_) => return Err(KeyHostError::Unavailable),
                }
            }
            self.parent
                .sync_all()
                .map_err(|_| KeyHostError::OutcomeUnknown)?;
            Ok(())
        }
    }

    impl StoreKeyHost for FileStoreKeyHost {
        fn provision(
            &mut self,
            store: LocalStoreId,
            interaction: KeyHostInteraction,
            entropy: &mut impl EntropySource,
        ) -> Result<ProtectedStoreKey, KeyHostError> {
            self.check_namespace()?;
            if let Some((published_file, bytes)) =
                read_secret_file(&self.parent, self.path_name.as_os_str())?
            {
                if let Some((staged_file, _)) =
                    read_secret_file(&self.parent, self.staging_name.as_os_str())?
                {
                    let pub_meta = published_file.metadata().map_err(unavailable)?;
                    let stg_meta = staged_file.metadata().map_err(unavailable)?;
                    if pub_meta.dev() != stg_meta.dev()
                        || pub_meta.ino() != stg_meta.ino()
                        || pub_meta.nlink() != 2
                    {
                        return Err(KeyHostError::InvalidKey);
                    }
                    unlinkat(
                        &self.parent,
                        self.staging_name.as_os_str(),
                        AtFlags::empty(),
                    )
                    .map_err(|_| KeyHostError::OutcomeUnknown)?;
                    self.parent
                        .sync_all()
                        .map_err(|_| KeyHostError::OutcomeUnknown)?;
                }
                let key = secret::decode(store, &bytes)?;
                return Ok(ProtectedStoreKey::explicit_key_file(store, key));
            }

            if let Some((staged_file, bytes)) =
                read_secret_file(&self.parent, self.staging_name.as_os_str())?
            {
                let expected = secret::decode(store, &bytes)?;
                let published_bytes = self.publish_staged(&staged_file)?;
                let restored = secret::decode(store, &published_bytes)?;
                if !secret::same(&expected, &restored) {
                    return Err(KeyHostError::InvalidKey);
                }
                return Ok(ProtectedStoreKey::explicit_key_file(store, restored));
            }

            if interaction == KeyHostInteraction::NonInteractive {
                return Err(KeyHostError::InteractionRequired);
            }

            let key =
                LocalStoreKey::generate(entropy).map_err(|_| KeyHostError::EntropyUnavailable)?;
            let payload = secret::encode(store, &key);
            let mut staged = File::from(
                openat(
                    &self.parent,
                    self.staging_name.as_os_str(),
                    OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::RDWR
                        | OFlags::CLOEXEC
                        | OFlags::NOFOLLOW,
                    Mode::from_raw_mode(0o600),
                )
                .map_err(|error| {
                    if error == rustix::io::Errno::EXIST {
                        KeyHostError::Ambiguous
                    } else {
                        KeyHostError::Unavailable
                    }
                })?,
            );
            check_file(&self.parent, &staged, self.staging_name.as_os_str())?;
            staged
                .write_all(&payload)
                .map_err(|_| KeyHostError::OutcomeUnknown)?;
            let published_bytes = self.publish_staged(&staged)?;
            let restored = secret::decode(store, &published_bytes)?;
            if !secret::same(&key, &restored) {
                return Err(KeyHostError::InvalidKey);
            }
            Ok(ProtectedStoreKey::explicit_key_file(store, restored))
        }

        fn unseal(
            &mut self,
            store: LocalStoreId,
            _interaction: KeyHostInteraction,
        ) -> Result<ProtectedStoreKey, KeyHostError> {
            self.check_namespace()?;
            let Some((_file, bytes)) = read_secret_file(&self.parent, self.path_name.as_os_str())?
            else {
                return Err(KeyHostError::UnknownKey);
            };
            let key = secret::decode(store, &bytes)?;
            Ok(ProtectedStoreKey::explicit_key_file(store, key))
        }
    }

    type SecretFileRead = Option<(File, Zeroizing<Vec<u8>>)>;

    fn read_secret_file(parent: &File, name: &OsStr) -> Result<SecretFileRead, KeyHostError> {
        let before = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(meta) => meta,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(KeyHostError::Unavailable),
        };
        if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
            || before.st_mode & 0o077 != 0
        {
            return Err(KeyHostError::UnsupportedProtection);
        }
        let mut file = File::from(
            openat(
                parent,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|_| KeyHostError::Unavailable)?,
        );
        check_file(parent, &file, name)?;
        let meta = file.metadata().map_err(unavailable)?;
        if meta.len() > MAX_PAYLOAD_LEN || !(1..=2).contains(&meta.nlink()) {
            return Err(KeyHostError::InvalidKey);
        }
        let payload_len = usize::try_from(meta.len()).map_err(|_| KeyHostError::InvalidKey)?;
        let mut bytes = Zeroizing::new(vec![0_u8; payload_len]);
        file.read_exact(&mut bytes).map_err(unavailable)?;
        if file.read(&mut [0]).map_err(unavailable)? != 0 {
            return Err(KeyHostError::InvalidKey);
        }
        check_file(parent, &file, name)?;
        Ok(Some((file, bytes)))
    }

    fn check_file(parent: &File, file: &File, name: &OsStr) -> Result<(), KeyHostError> {
        let held = file.metadata().map_err(unavailable)?;
        let current = statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| KeyHostError::InvalidKey)?;
        if FileType::from_raw_mode(current.st_mode) != FileType::RegularFile
            || current.st_mode & 0o077 != 0
        {
            return Err(KeyHostError::UnsupportedProtection);
        }
        if current.st_dev != held.dev() || current.st_ino != held.ino() {
            return Err(KeyHostError::InvalidKey);
        }
        Ok(())
    }

    fn unavailable(_: std::io::Error) -> KeyHostError {
        KeyHostError::Unavailable
    }

    #[cfg(test)]
    mod tests {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::time::{SystemTime, UNIX_EPOCH};

        use protocol_crypto::EntropyUnavailable;

        use super::*;

        struct DeterministicEntropy(u8);

        impl EntropySource for DeterministicEntropy {
            fn fill_256_bits(&mut self, dest: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
                for (idx, byte) in dest.iter_mut().enumerate() {
                    *byte = self.0.wrapping_add(u8::try_from(idx).unwrap());
                }
                self.0 = self.0.wrapping_add(1);
                Ok(())
            }
        }

        fn temp_dir(name: &str) -> PathBuf {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("time")
                .as_nanos();
            let dir = std::env::temp_dir().join(format!(
                "noosalt-keyhost-{name}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("create temp dir");
            dir
        }

        #[test]
        fn provision_unseal_round_trip_and_isolation() {
            let dir = temp_dir("roundtrip");
            let path = dir.join("store.key");
            let store = LocalStoreId::from_bytes([0x11; 32]);
            let other = LocalStoreId::from_bytes([0x22; 32]);
            let mut entropy = DeterministicEntropy(1);

            let mut host = FileStoreKeyHost::approve_target(&path).unwrap();
            assert_eq!(
                host.provision(store, KeyHostInteraction::NonInteractive, &mut entropy)
                    .err(),
                Some(KeyHostError::InteractionRequired)
            );
            assert_eq!(
                host.unseal(store, KeyHostInteraction::NonInteractive).err(),
                Some(KeyHostError::UnknownKey)
            );

            let first = host
                .provision(store, KeyHostInteraction::UserInitiated, &mut entropy)
                .unwrap();
            assert_eq!(first.store_id(), store);
            let (_file, raw_first) = read_secret_file(&host.parent, host.path_name.as_os_str())
                .unwrap()
                .unwrap();
            let decoded_first = secret::decode(store, &raw_first).unwrap();

            let second = host
                .provision(store, KeyHostInteraction::NonInteractive, &mut entropy)
                .unwrap();
            let unsealed = host
                .unseal(store, KeyHostInteraction::NonInteractive)
                .unwrap();
            assert_eq!(second.store_id(), store);
            assert_eq!(unsealed.store_id(), store);

            assert_eq!(
                host.unseal(other, KeyHostInteraction::NonInteractive).err(),
                Some(KeyHostError::InvalidKey)
            );

            // Concurrent writer on same approved key target fails with Busy.
            assert_eq!(
                FileStoreKeyHost::approve_target(&path).err(),
                Some(KeyHostError::Busy)
            );
            drop(host);

            // Reopening in a new host instance restores the exact same secret.
            let mut reopened = FileStoreKeyHost::approve_target(&path).unwrap();
            let unsealed2 = reopened
                .unseal(store, KeyHostInteraction::NonInteractive)
                .unwrap();
            assert_eq!(unsealed2.store_id(), store);
            let (_file, raw_reopened) =
                read_secret_file(&reopened.parent, reopened.path_name.as_os_str())
                    .unwrap()
                    .unwrap();
            let decoded_reopened = secret::decode(store, &raw_reopened).unwrap();
            assert!(secret::same(&decoded_first, &decoded_reopened));

            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn rejects_broad_permissions_and_symlinks() {
            let dir = temp_dir("perms");
            let path = dir.join("store.key");
            let store = LocalStoreId::from_bytes([0x33; 32]);
            let mut entropy = DeterministicEntropy(7);

            let mut host = FileStoreKeyHost::approve_target(&path).unwrap();
            host.provision(store, KeyHostInteraction::UserInitiated, &mut entropy)
                .unwrap();

            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                host.unseal(store, KeyHostInteraction::NonInteractive).err(),
                Some(KeyHostError::UnsupportedProtection)
            );

            let sym = dir.join("sym.key");
            symlink(&path, &sym).unwrap();
            let mut sym_host = FileStoreKeyHost::approve_target(&sym).unwrap();
            assert_eq!(
                sym_host
                    .unseal(store, KeyHostInteraction::NonInteractive)
                    .err(),
                Some(KeyHostError::UnsupportedProtection)
            );

            let _ = std::fs::remove_dir_all(&dir);
        }

        #[test]
        fn delete_removes_key_file_and_is_idempotent() {
            let dir = temp_dir("delete");
            let path = dir.join("store.key");
            let store = LocalStoreId::from_bytes([0x44; 32]);
            let mut entropy = DeterministicEntropy(9);

            let mut host = FileStoreKeyHost::approve_target(&path).unwrap();
            host.provision(store, KeyHostInteraction::UserInitiated, &mut entropy)
                .unwrap();
            assert!(path.exists());

            host.delete(store).unwrap();
            assert!(!path.exists());
            host.delete(store).unwrap();
            assert_eq!(
                host.unseal(store, KeyHostInteraction::NonInteractive).err(),
                Some(KeyHostError::UnknownKey)
            );

            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}

#[cfg(not(unix))]
mod platform {
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};

    use local_repository::WriterLock;
    use protocol_crypto::{
        EntropySource, KeyHostError, KeyHostInteraction, LocalStoreKey, ProtectedStoreKey,
        StoreKeyHost,
    };
    use protocol_types::LocalStoreId;
    use zeroize::Zeroizing;

    use crate::secret::{self, map_writer_error};

    const MAX_PAYLOAD_LEN: u64 = 256;

    pub struct FileStoreKeyHost {
        path: PathBuf,
        staging: PathBuf,
        writer: WriterLock,
    }

    impl FileStoreKeyHost {
        pub fn approve_target(path: impl AsRef<Path>) -> Result<Self, KeyHostError> {
            let path = path.as_ref();
            let name = path.file_name().ok_or(KeyHostError::InvalidKey)?;
            let parent_path = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()
                .map_err(|_| KeyHostError::Unavailable)?;
            let path = parent_path.join(name);
            let mut auxiliary = name.to_os_string();
            auxiliary.push(".noosalt-store-key-v1");
            let staging = parent_path.join(&auxiliary).with_added_extension("pending");
            let writer =
                WriterLock::acquire(parent_path.join(auxiliary).with_added_extension("writer"))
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

    impl StoreKeyHost for FileStoreKeyHost {
        fn provision(
            &mut self,
            store: LocalStoreId,
            interaction: KeyHostInteraction,
            entropy: &mut impl EntropySource,
        ) -> Result<ProtectedStoreKey, KeyHostError> {
            self.writer.check().map_err(map_writer_error)?;
            if let Some(bytes) = read_secret(&self.path)? {
                let key = secret::decode(store, &bytes)?;
                if let Some(staged_bytes) = read_secret(&self.staging)? {
                    if !staged_bytes.is_empty() {
                        let staged_key = secret::decode(store, &staged_bytes)
                            .map_err(|_| KeyHostError::Ambiguous)?;
                        if !secret::same(&key, &staged_key) {
                            return Err(KeyHostError::Ambiguous);
                        }
                    }
                    std::fs::remove_file(&self.staging)
                        .map_err(|_| KeyHostError::OutcomeUnknown)?;
                }
                return Ok(ProtectedStoreKey::explicit_key_file(store, key));
            }
            if let Some(bytes) = read_secret(&self.staging)? {
                if bytes.is_empty() {
                    std::fs::remove_file(&self.staging)
                        .map_err(|_| KeyHostError::OutcomeUnknown)?;
                } else {
                    let expected = secret::decode(store, &bytes)?;
                    publish_staging(&self.staging, &self.path, store, &expected)?;
                    let restored_bytes =
                        read_secret(&self.path)?.ok_or(KeyHostError::OutcomeUnknown)?;
                    let restored = secret::decode(store, &restored_bytes)?;
                    if !secret::same(&expected, &restored) {
                        return Err(KeyHostError::InvalidKey);
                    }
                    return Ok(ProtectedStoreKey::explicit_key_file(store, restored));
                }
            }
            if interaction == KeyHostInteraction::NonInteractive {
                return Err(KeyHostError::InteractionRequired);
            }
            let key =
                LocalStoreKey::generate(entropy).map_err(|_| KeyHostError::EntropyUnavailable)?;
            let payload = secret::encode(store, &key);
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
            if staged.write_all(&payload).is_err() || staged.sync_all().is_err() {
                drop(staged);
                remove_staging_best_effort(&self.staging);
                return Err(KeyHostError::OutcomeUnknown);
            }
            drop(staged);
            publish_staging(&self.staging, &self.path, store, &key)?;
            let saved = read_secret(&self.path)?.ok_or(KeyHostError::OutcomeUnknown)?;
            let restored = secret::decode(store, &saved)?;
            if !secret::same(&key, &restored) {
                return Err(KeyHostError::InvalidKey);
            }
            Ok(ProtectedStoreKey::explicit_key_file(store, restored))
        }

        fn unseal(
            &mut self,
            store: LocalStoreId,
            _interaction: KeyHostInteraction,
        ) -> Result<ProtectedStoreKey, KeyHostError> {
            self.writer.check().map_err(map_writer_error)?;
            if let Some(bytes) = read_secret(&self.path)? {
                let key = secret::decode(store, &bytes)?;
                return Ok(ProtectedStoreKey::explicit_key_file(store, key));
            }
            if let Some(staged_bytes) = read_secret(&self.staging)?
                && !staged_bytes.is_empty()
            {
                return Err(KeyHostError::OutcomeUnknown);
            }
            Err(KeyHostError::UnknownKey)
        }
    }

    fn remove_staging_best_effort(path: &Path) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "key file is already published or aborted; unlinking staging file is best-effort cleanup"
        )]
        let _ = std::fs::remove_file(path);
    }

    fn publish_staging(
        staging: &Path,
        path: &Path,
        store: LocalStoreId,
        expected: &LocalStoreKey,
    ) -> Result<(), KeyHostError> {
        let publish_res = match std::fs::hard_link(staging, path) {
            Ok(()) => {
                remove_staging_best_effort(staging);
                Ok(())
            }
            Err(err)
                if cfg!(windows)
                    && (err.kind() == std::io::ErrorKind::Unsupported
                        || matches!(err.raw_os_error(), Some(1 | 50))) =>
            {
                move_file_no_replace(staging, path)
            }
            Err(err) => Err(err),
        };
        match publish_res {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = read_secret(path)?.ok_or(KeyHostError::OutcomeUnknown)?;
                let restored = secret::decode(store, &existing)?;
                if !secret::same(expected, &restored) {
                    return Err(KeyHostError::InvalidKey);
                }
                remove_staging_best_effort(staging);
                Ok(())
            }
            Err(_) => Err(KeyHostError::OutcomeUnknown),
        }
    }

    #[cfg(windows)]
    fn move_file_no_replace(staging: &Path, path: &Path) -> std::io::Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Foundation::{
            ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, GetLastError,
        };
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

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
        Err(std::io::Error::from_raw_os_error(code.cast_signed()))
    }

    #[cfg(not(windows))]
    fn move_file_no_replace(_staging: &Path, _path: &Path) -> std::io::Result<()> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "hard_link fallback unavailable",
        ))
    }

    fn read_secret(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, KeyHostError> {
        let meta = match path.symlink_metadata() {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(KeyHostError::Unavailable),
        };
        if !meta.is_file() {
            return Err(KeyHostError::UnsupportedProtection);
        }
        if meta.len() > MAX_PAYLOAD_LEN {
            return Err(KeyHostError::InvalidKey);
        }
        let len = usize::try_from(meta.len()).map_err(|_| KeyHostError::InvalidKey)?;
        let mut file = File::open(path).map_err(|_| KeyHostError::Unavailable)?;
        let mut bytes = Zeroizing::new(vec![0_u8; len]);
        file.read_exact(&mut bytes)
            .map_err(|_| KeyHostError::Unavailable)?;
        Ok(Some(bytes))
    }
}

pub use platform::FileStoreKeyHost;
