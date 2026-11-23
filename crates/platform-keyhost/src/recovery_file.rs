fn map_writer_error(
    error: local_repository::RepositoryError,
) -> identity_root::RecoveryMaterialError {
    use identity_root::RecoveryMaterialError as Error;
    match error {
        local_repository::RepositoryError::Busy => Error::Busy,
        local_repository::RepositoryError::Corrupt => Error::InvalidMaterial,
        local_repository::RepositoryError::OutcomeUnknown => Error::OutcomeUnknown,
        _ => Error::Unavailable,
    }
}

#[cfg(test)]
mod writer_error_tests {
    use super::map_writer_error;
    use identity_root::RecoveryMaterialError as Error;
    use local_repository::RepositoryError;

    #[test]
    fn writer_error_mapping_preserves_outcome_unknown() {
        assert_eq!(map_writer_error(RepositoryError::Busy), Error::Busy);
        assert_eq!(
            map_writer_error(RepositoryError::Corrupt),
            Error::InvalidMaterial
        );
        assert_eq!(
            map_writer_error(RepositoryError::OutcomeUnknown),
            Error::OutcomeUnknown
        );
        assert_eq!(
            map_writer_error(RepositoryError::Unavailable),
            Error::Unavailable
        );
    }
}

#[cfg(unix)]
mod unix_host {
    use super::map_writer_error;
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::unix::fs::MetadataExt;
    use std::path::{Path, PathBuf};

    use identity_root::{
        RecoveryCard, RecoveryCardBytes, RecoveryMaterial, RecoveryMaterialError as Error,
        RecoveryMaterialHost, RecoveryMaterialReceipt, RecoverySetupRequest,
    };
    use local_repository::WriterLock;
    use protocol_crypto::{EntropySource, KeyHostInteraction};
    use protocol_types::RecoveryTargetId;
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, openat, statat, unlinkat};
    use zeroize::Zeroizing;

    /// A trusted, explicitly approved readable recovery-card file and its adjacent
    /// staging/lock names. Never use an ordinary application data path by default.
    /// This adapter proves local file barriers only, not independent custody,
    /// encryption at rest, a completed setup, or any backup of file contents.
    pub struct FileRecoveryMaterialHost {
        pub(super) target: RecoveryTargetId,
        #[cfg(all(test, target_os = "linux"))]
        pub(super) staging: PathBuf,
        path_name: OsString,
        staging_name: OsString,
        pub(super) parent_path: PathBuf,
        pub(super) parent: File,
        pub(super) writer: WriterLock,
        pub(super) known: Option<RecoveryMaterialReceipt>,
        pub(super) prepared: Option<PreparedCard>,
        pub(super) rejected: Option<Error>,
        #[cfg(all(test, target_os = "linux"))]
        pub(super) fault: Option<(super::tests::Boundary, bool)>,
    }

    pub(super) struct PreparedCard {
        pub(super) bytes: RecoveryCardBytes,
        file: Option<File>,
    }

    pub(super) struct CardFile {
        file: File,
        card: RecoveryCard,
    }

    impl FileRecoveryMaterialHost {
        /// Trusted UI assembly calls this only after approval of this recovery
        /// destination and its readable-root consequences. It is not a file picker
        /// or a capability that may be reconstructed from an untrusted UI path.
        pub fn approve_target(path: impl AsRef<Path>) -> Result<Self, Error> {
            let path = path.as_ref();
            let name = path.file_name().ok_or(Error::WrongTarget)?;
            let parent_path = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()
                .map_err(|_| Error::Unavailable)?;
            let path = parent_path.join(name);
            let path_name = name.to_os_string();
            let mut auxiliary = name.to_os_string();
            auxiliary.push(".noosalt-recovery-v1");
            let mut staging_name = auxiliary.clone();
            staging_name.push(".pending");
            #[cfg(all(test, target_os = "linux"))]
            let staging = parent_path.join(&staging_name);
            let writer =
                WriterLock::acquire(parent_path.join(auxiliary).with_added_extension("writer"))
                    .map_err(map_writer_error)?;
            let parent = File::open(&parent_path).map_err(|_| Error::Unavailable)?;
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"resource-approved-recovery-file-target-v1");
            hasher.update(path.as_os_str().as_encoded_bytes());
            Ok(Self {
                target: RecoveryTargetId::from_bytes(*hasher.finalize().as_bytes()),
                #[cfg(all(test, target_os = "linux"))]
                staging,
                path_name,
                staging_name,
                parent_path,
                parent,
                writer,
                known: None,
                prepared: None,
                rejected: None,
                #[cfg(all(test, target_os = "linux"))]
                fault: None,
            })
        }

        fn preflight(
            &self,
            target: RecoveryTargetId,
            interaction: KeyHostInteraction,
        ) -> Result<(), Error> {
            if interaction != KeyHostInteraction::UserInitiated {
                return Err(Error::InteractionRequired);
            }
            if target != self.target {
                return Err(Error::WrongTarget);
            }
            if let Some(error) = self.rejected {
                return Err(error);
            }
            Ok(())
        }

        fn check_namespace(&self) -> Result<(), Error> {
            self.writer.check().map_err(map_writer_error)?;
            let current =
                std::fs::metadata(&self.parent_path).map_err(|_| Error::InvalidMaterial)?;
            let held = self.parent.metadata().map_err(|_| Error::Unavailable)?;
            if !current.is_dir() || current.dev() != held.dev() || current.ino() != held.ino() {
                return Err(Error::InvalidMaterial);
            }
            Ok(())
        }

        fn remember<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
            if let Err(
                error @ (Error::Conflict | Error::InvalidMaterial | Error::UnknownMaterial),
            ) = result
            {
                self.rejected = Some(error);
                self.prepared = None;
            }
            result
        }

        fn observe(
            &mut self,
            request: RecoverySetupRequest,
            card: &RecoveryCard,
        ) -> Result<(), Error> {
            if card.operation() != request.operation || card.binding().profile != request.profile {
                return Err(Error::Conflict);
            }
            let receipt = RecoveryMaterialReceipt {
                request,
                material: card.binding(),
                card: card.id(),
            };
            if self.known.is_some_and(|known| known != receipt) {
                return Err(Error::InvalidMaterial);
            }
            self.known = Some(receipt);
            Ok(())
        }

        fn provision_inner(
            &mut self,
            request: RecoverySetupRequest,
            entropy: &mut impl EntropySource,
        ) -> Result<RecoveryMaterial, Error> {
            self.check_namespace()?;
            if let Some(card) = read_card(&self.parent, self.path_name.as_os_str())? {
                self.observe(request, &card.card)?;
                return self.finish(card);
            }
            if self.prepared.is_some() {
                self.write_prepared()?;
            }
            let staged = match read_card(&self.parent, self.staging_name.as_os_str())? {
                Some(card) => card,
                None => {
                    if self.known.is_some() {
                        return Err(Error::UnknownMaterial);
                    }
                    let card = RecoveryCard::generate(request.operation, request.profile, entropy)
                        .map_err(|error| match error {
                            identity_root::IdentityError::EntropyUnavailable => {
                                Error::EntropyUnavailable
                            }
                            _ => Error::InvalidMaterial,
                        })?;
                    self.observe(request, &card)?;
                    self.prepared = Some(PreparedCard {
                        bytes: card.expose_bytes(),
                        file: None,
                    });
                    drop(card);
                    self.write_prepared()?;
                    read_card(&self.parent, self.staging_name.as_os_str())?
                        .ok_or(Error::UnknownMaterial)?
                }
            };
            self.publish_staged(request, staged)
        }

        fn publish_staged(
            &mut self,
            request: RecoverySetupRequest,
            staged: CardFile,
        ) -> Result<RecoveryMaterial, Error> {
            self.observe(request, &staged.card)?;
            if staged.file.metadata().map_err(unavailable)?.nlink() != 1 {
                return Err(Error::InvalidMaterial);
            }
            staged.file.sync_all().map_err(uncertain)?;
            self.parent.sync_all().map_err(uncertain)?;
            #[cfg(all(test, target_os = "linux"))]
            self.inject(super::tests::Boundary::Staged)?;
            check_file(&self.parent, &staged.file, self.staging_name.as_os_str())?;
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
                        Error::Conflict
                    } else {
                        Error::OutcomeUnknown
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
                .map_err(|_| Error::OutcomeUnknown)?;
            }
            #[cfg(all(test, target_os = "linux"))]
            self.inject(super::tests::Boundary::Linked)?;
            let published = read_card(&self.parent, self.path_name.as_os_str())?
                .ok_or(Error::OutcomeUnknown)?;
            self.observe(request, &published.card)?;
            self.finish(published)
        }

        fn write_prepared(&mut self) -> Result<(), Error> {
            let needs_open = self
                .prepared
                .as_ref()
                .ok_or(Error::Unavailable)?
                .file
                .is_none();
            if needs_open {
                let file = File::from(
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
                            Error::Conflict
                        } else {
                            Error::Unavailable
                        }
                    })?,
                );
                if let Some(prepared) = self.prepared.as_mut() {
                    prepared.file = Some(file);
                }
                #[cfg(all(test, target_os = "linux"))]
                self.inject(super::tests::Boundary::StageCreated)?;
            }
            let prepared = self.prepared.as_mut().ok_or(Error::Unavailable)?;
            let file = prepared.file.as_mut().ok_or(Error::Unavailable)?;
            check_file(&self.parent, file, self.staging_name.as_os_str())?;
            let meta = file.metadata().map_err(unavailable)?;
            let length_u64 = meta.len();
            if length_u64 > prepared.bytes.as_bytes().len() as u64 || meta.nlink() != 1 {
                return Err(Error::InvalidMaterial);
            }
            let length = usize::try_from(length_u64).map_err(|_| Error::InvalidMaterial)?;
            let mut prefix = Zeroizing::new(vec![0; length]);
            file.seek(SeekFrom::Start(0)).map_err(unavailable)?;
            file.read_exact(&mut prefix).map_err(unavailable)?;
            if *prefix != prepared.bytes.as_bytes()[..length] {
                return Err(Error::InvalidMaterial);
            }
            file.write_all(&prepared.bytes.as_bytes()[length..])
                .map_err(uncertain)?;
            file.sync_all().map_err(uncertain)?;
            check_file(&self.parent, file, self.staging_name.as_os_str())
        }

        fn finish(&mut self, published: CardFile) -> Result<RecoveryMaterial, Error> {
            if let Some(staged) = read_card(&self.parent, self.staging_name.as_os_str())? {
                let a = published.file.metadata().map_err(unavailable)?;
                let b = staged.file.metadata().map_err(unavailable)?;
                if a.dev() != b.dev() || a.ino() != b.ino() || a.nlink() != 2 {
                    return Err(Error::Conflict);
                }
                published.file.sync_all().map_err(uncertain)?;
                self.parent.sync_all().map_err(uncertain)?;
                check_file(&self.parent, &staged.file, self.staging_name.as_os_str())?;
                unlinkat(
                    &self.parent,
                    self.staging_name.as_os_str(),
                    AtFlags::empty(),
                )
                .map_err(|_| Error::OutcomeUnknown)?;
                #[cfg(all(test, target_os = "linux"))]
                self.inject(super::tests::Boundary::Unlinked)?;
            }
            if published.file.metadata().map_err(unavailable)?.nlink() != 1 {
                return Err(Error::InvalidMaterial);
            }
            published.file.sync_all().map_err(uncertain)?;
            self.parent.sync_all().map_err(uncertain)?;
            self.check_namespace()?;
            check_file(&self.parent, &published.file, self.path_name.as_os_str())?;
            #[cfg(all(test, target_os = "linux"))]
            self.inject(super::tests::Boundary::Finished)?;
            self.prepared = None;
            Ok(RecoveryMaterial::from_persisted_card(
                self.target,
                published.card,
            ))
        }
    }

    impl RecoveryMaterialHost for FileRecoveryMaterialHost {
        fn target(&self) -> RecoveryTargetId {
            self.target
        }

        fn provision(
            &mut self,
            request: RecoverySetupRequest,
            interaction: KeyHostInteraction,
            entropy: &mut impl EntropySource,
        ) -> Result<RecoveryMaterial, Error> {
            self.preflight(request.target, interaction)?;
            if self.known.is_some_and(|known| known.request != request) {
                return Err(Error::Conflict);
            }
            let result = self.provision_inner(request, entropy);
            self.remember(result)
        }

        fn read(
            &mut self,
            receipt: RecoveryMaterialReceipt,
            interaction: KeyHostInteraction,
        ) -> Result<RecoveryMaterial, Error> {
            self.preflight(receipt.request.target, interaction)?;
            if self.known.is_some_and(|known| known != receipt) {
                return Err(Error::Conflict);
            }
            self.known = Some(receipt);
            let result = (|| {
                self.check_namespace()?;
                if let Some(card) = read_card(&self.parent, self.path_name.as_os_str())? {
                    self.observe(receipt.request, &card.card)?;
                    return self.finish(card);
                }
                if self.prepared.is_some() {
                    self.write_prepared()?;
                }
                let staged = read_card(&self.parent, self.staging_name.as_os_str())?
                    .ok_or(Error::UnknownMaterial)?;
                self.publish_staged(receipt.request, staged)
            })();
            self.remember(result)
        }
    }

    pub(super) fn read_card(parent: &File, name: &OsStr) -> Result<Option<CardFile>, Error> {
        // Root bytes never follow a replaced parent pathname, even during a race.
        let before = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(metadata) => metadata,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(Error::Unavailable),
        };
        if FileType::from_raw_mode(before.st_mode) != FileType::RegularFile
            || before.st_mode & 0o077 != 0
        {
            return Err(Error::InvalidMaterial);
        }
        let mut file = File::from(
            openat(
                parent,
                name,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|_| Error::Unavailable)?,
        );
        check_file(parent, &file, name)?;
        let metadata = file.metadata().map_err(unavailable)?;
        if metadata.len() > RecoveryCard::maximum_encoded_length() as u64
            || !(1..=2).contains(&metadata.nlink())
        {
            return Err(Error::InvalidMaterial);
        }
        let encoded_len = usize::try_from(metadata.len()).map_err(|_| Error::InvalidMaterial)?;
        let mut bytes = Zeroizing::new(vec![0; encoded_len]);
        file.read_exact(&mut bytes).map_err(unavailable)?;
        if file.read(&mut [0]).map_err(unavailable)? != 0 {
            return Err(Error::InvalidMaterial);
        }
        let card = RecoveryCard::import(&bytes).map_err(|_| Error::InvalidMaterial)?;
        check_file(parent, &file, name)?;
        Ok(Some(CardFile { file, card }))
    }

    fn check_file(parent: &File, file: &File, name: &OsStr) -> Result<(), Error> {
        let held = file.metadata().map_err(unavailable)?;
        let current =
            statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).map_err(|_| Error::InvalidMaterial)?;
        if FileType::from_raw_mode(current.st_mode) != FileType::RegularFile
            || current.st_mode & 0o077 != 0
            || current.st_dev != held.dev()
            || current.st_ino != held.ino()
        {
            return Err(Error::InvalidMaterial);
        }
        Ok(())
    }

    fn unavailable(_: std::io::Error) -> Error {
        Error::Unavailable
    }
    fn uncertain(_: std::io::Error) -> Error {
        Error::OutcomeUnknown
    }
}

#[cfg(all(test, target_os = "linux"))]
use identity_root::{
    RecoveryCard, RecoveryMaterialError as Error, RecoveryMaterialHost, RecoveryMaterialReceipt,
    RecoverySetupRequest,
};
#[cfg(all(test, target_os = "linux"))]
use protocol_crypto::{EntropySource, KeyHostInteraction};
#[cfg(all(test, target_os = "linux"))]
use protocol_types::RecoveryTargetId;
#[cfg(all(test, target_os = "linux"))]
use std::io::Write;
#[cfg(all(test, target_os = "linux"))]
use std::os::unix::fs::MetadataExt;
#[cfg(all(test, target_os = "linux"))]
use std::path::{Path, PathBuf};
#[cfg(unix)]
pub use unix_host::FileRecoveryMaterialHost;
#[cfg(all(test, target_os = "linux"))]
use zeroize::Zeroizing;

#[cfg(not(unix))]
mod windows_host {
    use super::map_writer_error;
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::path::{Path, PathBuf};

    use identity_root::{
        RecoveryCard, RecoveryMaterial, RecoveryMaterialError as Error, RecoveryMaterialHost,
        RecoveryMaterialReceipt, RecoverySetupRequest,
    };
    use local_repository::WriterLock;
    use protocol_crypto::{EntropySource, KeyHostInteraction};
    use protocol_types::RecoveryTargetId;
    use zeroize::Zeroizing;

    pub struct FileRecoveryMaterialHost {
        target: RecoveryTargetId,
        path: PathBuf,
        staging: PathBuf,
        writer: WriterLock,
    }

    impl FileRecoveryMaterialHost {
        pub fn approve_target(path: impl AsRef<Path>) -> Result<Self, Error> {
            let path = path.as_ref();
            let name = path.file_name().ok_or(Error::WrongTarget)?;
            let parent_path = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."))
                .canonicalize()
                .map_err(|_| Error::Unavailable)?;
            let path = parent_path.join(name);
            let mut auxiliary = name.to_os_string();
            auxiliary.push(".noosalt-recovery-v1");
            let staging = parent_path.join(&auxiliary).with_added_extension("pending");
            let writer =
                WriterLock::acquire(parent_path.join(auxiliary).with_added_extension("writer"))
                    .map_err(map_writer_error)?;
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"resource-approved-recovery-file-target-v1");
            hasher.update(path.as_os_str().as_encoded_bytes());
            Ok(Self {
                target: RecoveryTargetId::from_bytes(*hasher.finalize().as_bytes()),
                path,
                staging,
                writer,
            })
        }
    }

    impl RecoveryMaterialHost for FileRecoveryMaterialHost {
        fn target(&self) -> RecoveryTargetId {
            self.target
        }

        fn provision(
            &mut self,
            request: RecoverySetupRequest,
            interaction: KeyHostInteraction,
            entropy: &mut impl EntropySource,
        ) -> Result<RecoveryMaterial, Error> {
            if interaction != KeyHostInteraction::UserInitiated {
                return Err(Error::InteractionRequired);
            }
            if request.target != self.target {
                return Err(Error::WrongTarget);
            }
            self.writer.check().map_err(map_writer_error)?;
            if let Some(card) = read_card_path(&self.path)? {
                if card.operation() != request.operation
                    || card.binding().profile != request.profile
                {
                    return Err(Error::Conflict);
                }
                remove_staging_best_effort(&self.staging);
                return Ok(RecoveryMaterial::from_persisted_card(self.target, card));
            }
            if let Some(staged_card) = read_card_path(&self.staging)? {
                if staged_card.operation() != request.operation
                    || staged_card.binding().profile != request.profile
                {
                    return Err(Error::Conflict);
                }
                publish_recovery_hard_link(&self.staging, &self.path, staged_card.id())?;
                let published = read_card_path(&self.path)?.ok_or(Error::OutcomeUnknown)?;
                return Ok(RecoveryMaterial::from_persisted_card(
                    self.target,
                    published,
                ));
            }
            let card = RecoveryCard::generate(request.operation, request.profile, entropy)
                .map_err(|error| match error {
                    identity_root::IdentityError::EntropyUnavailable => Error::EntropyUnavailable,
                    _ => Error::InvalidMaterial,
                })?;
            let bytes = card.expose_bytes();
            let mut staged = OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .open(&self.staging)
                .map_err(|err| {
                    if err.kind() == std::io::ErrorKind::AlreadyExists {
                        Error::Conflict
                    } else {
                        Error::Unavailable
                    }
                })?;
            staged
                .write_all(bytes.as_bytes())
                .map_err(|_| Error::OutcomeUnknown)?;
            staged.sync_all().map_err(|_| Error::OutcomeUnknown)?;
            drop(staged);
            publish_recovery_hard_link(&self.staging, &self.path, card.id())?;
            let published = read_card_path(&self.path)?.ok_or(Error::OutcomeUnknown)?;
            Ok(RecoveryMaterial::from_persisted_card(
                self.target,
                published,
            ))
        }

        fn read(
            &mut self,
            receipt: RecoveryMaterialReceipt,
            interaction: KeyHostInteraction,
        ) -> Result<RecoveryMaterial, Error> {
            if interaction != KeyHostInteraction::UserInitiated {
                return Err(Error::InteractionRequired);
            }
            if receipt.request.target != self.target {
                return Err(Error::WrongTarget);
            }
            self.writer.check().map_err(map_writer_error)?;
            let Some(card) = read_card_path(&self.path)? else {
                return Err(Error::UnknownMaterial);
            };
            if card.operation() != receipt.request.operation
                || card.binding() != receipt.material
                || card.id() != receipt.card
            {
                return Err(Error::Conflict);
            }
            Ok(RecoveryMaterial::from_persisted_card(self.target, card))
        }
    }

    fn remove_staging_best_effort(path: &Path) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "recovery card is already published or aborted; unlinking staging file is best-effort cleanup"
        )]
        let _ = std::fs::remove_file(path);
    }

    fn publish_recovery_hard_link(
        staging: &Path,
        path: &Path,
        expected_card_id: protocol_types::RecoveryCardId,
    ) -> Result<(), Error> {
        match std::fs::hard_link(staging, path) {
            Ok(()) => {
                remove_staging_best_effort(staging);
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let existing = read_card_path(path)?.ok_or(Error::OutcomeUnknown)?;
                if existing.id() != expected_card_id {
                    return Err(Error::Conflict);
                }
                remove_staging_best_effort(staging);
                Ok(())
            }
            Err(_) => Err(Error::OutcomeUnknown),
        }
    }

    fn read_card_path(path: &Path) -> Result<Option<RecoveryCard>, Error> {
        let meta = match path.symlink_metadata() {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Unavailable),
        };
        if !meta.is_file() || meta.len() > RecoveryCard::maximum_encoded_length() as u64 {
            return Err(Error::InvalidMaterial);
        }
        let len = usize::try_from(meta.len()).map_err(|_| Error::InvalidMaterial)?;
        let mut file = File::open(path).map_err(|_| Error::Unavailable)?;
        let mut bytes = Zeroizing::new(vec![0; len]);
        file.read_exact(&mut bytes)
            .map_err(|_| Error::Unavailable)?;
        let card = RecoveryCard::import(&bytes).map_err(|_| Error::InvalidMaterial)?;
        Ok(Some(card))
    }
}

#[cfg(not(unix))]
pub use windows_host::FileRecoveryMaterialHost;

#[cfg(all(test, target_os = "linux"))]
mod tests;
