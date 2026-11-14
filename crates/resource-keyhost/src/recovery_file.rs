use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use resource_crypto::EntropySource;
use resource_identity::{RecoveryCard, RecoveryCardBytes};
use resource_repository::WriterLock;
use resource_service::{
    KeyHostInteraction, RecoveryMaterial, RecoveryMaterialError as Error, RecoveryMaterialHost,
    RecoveryMaterialReceipt, RecoverySetupRequest,
};
use resource_types::RecoveryTargetId;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, linkat, openat, statat, unlinkat};
use zeroize::Zeroizing;

/// A trusted, explicitly approved readable recovery-card file and its adjacent
/// staging/lock names. Never use an ordinary application data path by default.
/// This adapter proves local file barriers only, not independent custody,
/// encryption at rest, a completed setup, or any backup of file contents.
pub struct FileRecoveryMaterialHost {
    target: RecoveryTargetId,
    path: PathBuf,
    staging: PathBuf,
    parent_path: PathBuf,
    parent: File,
    writer: WriterLock,
    known: Option<RecoveryMaterialReceipt>,
    prepared: Option<PreparedCard>,
    rejected: Option<Error>,
    #[cfg(test)]
    fault: Option<(tests::Boundary, bool)>,
}

struct PreparedCard {
    bytes: RecoveryCardBytes,
    file: Option<File>,
}

struct CardFile {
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
        let mut auxiliary = name.to_os_string();
        auxiliary.push(".noosalt-recovery-v1");
        let staging = parent_path.join(&auxiliary).with_added_extension("pending");
        let writer =
            WriterLock::acquire(parent_path.join(auxiliary).with_added_extension("writer"))
                .map_err(map_writer_error)?;
        let parent = File::open(&parent_path).map_err(|_| Error::Unavailable)?;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-approved-recovery-file-target-v1");
        hasher.update(path.as_os_str().as_bytes());
        Ok(Self {
            target: RecoveryTargetId::from_bytes(*hasher.finalize().as_bytes()),
            path,
            staging,
            parent_path,
            parent,
            writer,
            known: None,
            prepared: None,
            rejected: None,
            #[cfg(test)]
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
        let current = std::fs::metadata(&self.parent_path).map_err(|_| Error::InvalidMaterial)?;
        let held = self.parent.metadata().map_err(|_| Error::Unavailable)?;
        if !current.is_dir() || current.dev() != held.dev() || current.ino() != held.ino() {
            return Err(Error::InvalidMaterial);
        }
        Ok(())
    }

    fn remember<T>(&mut self, result: Result<T, Error>) -> Result<T, Error> {
        if let Err(error @ (Error::Conflict | Error::InvalidMaterial | Error::UnknownMaterial)) =
            result
        {
            self.rejected = Some(error);
            self.prepared = None;
        }
        result
    }

    fn observe(&mut self, request: RecoverySetupRequest, card: &RecoveryCard) -> Result<(), Error> {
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
        if let Some(card) = read_card(&self.parent, name(&self.path))? {
            self.observe(request, &card.card)?;
            return self.finish(card);
        }
        if self.prepared.is_some() {
            self.write_prepared()?;
        }
        let staged = match read_card(&self.parent, name(&self.staging))? {
            Some(card) => card,
            None => {
                if self.known.is_some() {
                    return Err(Error::UnknownMaterial);
                }
                let card = RecoveryCard::generate(request.operation, request.profile, entropy)
                    .map_err(|error| match error {
                        resource_identity::IdentityError::EntropyUnavailable => {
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
                read_card(&self.parent, name(&self.staging))?.ok_or(Error::UnknownMaterial)?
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
        #[cfg(test)]
        self.inject(tests::Boundary::Staged)?;
        check_file(&self.parent, &staged.file, name(&self.staging))?;
        linkat(
            &self.parent,
            name(&self.staging),
            &self.parent,
            name(&self.path),
            AtFlags::empty(),
        )
        .map_err(|_| Error::OutcomeUnknown)?;
        #[cfg(test)]
        self.inject(tests::Boundary::Linked)?;
        let published = read_card(&self.parent, name(&self.path))?.ok_or(Error::OutcomeUnknown)?;
        self.observe(request, &published.card)?;
        self.finish(published)
    }

    fn write_prepared(&mut self) -> Result<(), Error> {
        if self.prepared.as_ref().unwrap().file.is_none() {
            let file = File::from(
                openat(
                    &self.parent,
                    name(&self.staging),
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
            self.prepared.as_mut().unwrap().file = Some(file);
            #[cfg(test)]
            self.inject(tests::Boundary::StageCreated)?;
        }
        let prepared = self.prepared.as_mut().unwrap();
        let file = prepared.file.as_mut().unwrap();
        check_file(&self.parent, file, name(&self.staging))?;
        let length = file.metadata().map_err(unavailable)?.len();
        if length > prepared.bytes.as_bytes().len() as u64
            || file.metadata().map_err(unavailable)?.nlink() != 1
        {
            return Err(Error::InvalidMaterial);
        }
        let mut prefix = Zeroizing::new(vec![0; length as usize]);
        file.seek(SeekFrom::Start(0)).map_err(unavailable)?;
        file.read_exact(&mut prefix).map_err(unavailable)?;
        if *prefix != prepared.bytes.as_bytes()[..length as usize] {
            return Err(Error::InvalidMaterial);
        }
        file.write_all(&prepared.bytes.as_bytes()[length as usize..])
            .map_err(uncertain)?;
        file.sync_all().map_err(uncertain)?;
        check_file(&self.parent, file, name(&self.staging))
    }

    fn finish(&mut self, published: CardFile) -> Result<RecoveryMaterial, Error> {
        if let Some(staged) = read_card(&self.parent, name(&self.staging))? {
            let a = published.file.metadata().map_err(unavailable)?;
            let b = staged.file.metadata().map_err(unavailable)?;
            if a.dev() != b.dev() || a.ino() != b.ino() || a.nlink() != 2 {
                return Err(Error::Conflict);
            }
            published.file.sync_all().map_err(uncertain)?;
            self.parent.sync_all().map_err(uncertain)?;
            check_file(&self.parent, &staged.file, name(&self.staging))?;
            unlinkat(&self.parent, name(&self.staging), AtFlags::empty())
                .map_err(|_| Error::OutcomeUnknown)?;
            #[cfg(test)]
            self.inject(tests::Boundary::Unlinked)?;
        }
        if published.file.metadata().map_err(unavailable)?.nlink() != 1 {
            return Err(Error::InvalidMaterial);
        }
        published.file.sync_all().map_err(uncertain)?;
        self.parent.sync_all().map_err(uncertain)?;
        self.check_namespace()?;
        check_file(&self.parent, &published.file, name(&self.path))?;
        #[cfg(test)]
        self.inject(tests::Boundary::Finished)?;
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
            if let Some(card) = read_card(&self.parent, name(&self.path))? {
                self.observe(receipt.request, &card.card)?;
                return self.finish(card);
            }
            if self.prepared.is_some() {
                self.write_prepared()?;
            }
            let staged =
                read_card(&self.parent, name(&self.staging))?.ok_or(Error::UnknownMaterial)?;
            self.publish_staged(receipt.request, staged)
        })();
        self.remember(result)
    }
}

fn read_card(parent: &File, name: &OsStr) -> Result<Option<CardFile>, Error> {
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
    let mut bytes = Zeroizing::new(vec![0; metadata.len() as usize]);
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

fn name(path: &Path) -> &OsStr {
    path.file_name().expect("approved leaf name")
}

fn unavailable(_: std::io::Error) -> Error {
    Error::Unavailable
}
fn uncertain(_: std::io::Error) -> Error {
    Error::OutcomeUnknown
}

fn map_writer_error(error: resource_core::repository::RepositoryError) -> Error {
    match error {
        resource_core::repository::RepositoryError::Busy => Error::Busy,
        resource_core::repository::RepositoryError::Corrupt => Error::InvalidMaterial,
        _ => Error::Unavailable,
    }
}

#[cfg(test)]
mod tests;
