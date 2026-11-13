use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use resource_core::repository::{ObjectRepository, RepositoryError};
use resource_types::cipher::CipherObjectV1;
use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::{LocalStoreId, ObjectId};

use crate::writer::WriterLock;

const FORMAT: &[u8] = b"resource-object-repository-v1\n";

struct ObjectRepositoryFormat(LocalStoreId);

impl WireValue for ObjectRepositoryFormat {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.bytes(FORMAT);
        self.0.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != FORMAT {
            return Err(DecodeError::UnsupportedProfile);
        }
        Ok(Self(LocalStoreId::decode(decoder)?))
    }
}

/// Linux content-addressed files with one host writer. The host owns a private
/// parent directory; no plaintext, DEKs or resource names enter this adapter.
pub struct FileObjectRepository {
    root: PathBuf,
    store: LocalStoreId,
    parent: File,
    directory: File,
    objects: File,
    staging: File,
    _writer: WriterLock,
    sequence: u64,
    recovery_required: bool,
    #[cfg(test)]
    fault: Option<(tests::Boundary, bool)>,
}

impl FileObjectRepository {
    pub fn create(path: impl AsRef<Path>, store: LocalStoreId) -> Result<Self, RepositoryError> {
        let path = path.as_ref();
        let name = path.file_name().ok_or(RepositoryError::Unavailable)?;
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = parent.canonicalize().map_err(unavailable)?;
        let root = parent.join(name);
        DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    RepositoryError::Conflict
                } else {
                    RepositoryError::Unavailable
                }
            })?;
        for name in ["objects", "staging"] {
            DirBuilder::new()
                .mode(0o700)
                .create(root.join(name))
                .map_err(unavailable)?;
        }
        let mut format = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(root.join("format"))
            .map_err(unavailable)?;
        format
            .write_all(&ObjectRepositoryFormat(store).to_canonical_bytes())
            .map_err(unavailable)?;
        format
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        Self::open(root)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, RepositoryError> {
        let root = path.as_ref().canonicalize().map_err(unavailable)?;
        let parent = root.parent().ok_or(RepositoryError::Unavailable)?;
        let mut format_file = regular_file(&root.join("format"))?;
        let length = ObjectRepositoryFormat(LocalStoreId::from_bytes([0; 32]))
            .to_canonical_bytes()
            .len();
        if format_file.metadata().map_err(unavailable)?.len() != length as u64 {
            return Err(RepositoryError::Corrupt);
        }
        let mut format = vec![0; length];
        format_file.read_exact(&mut format).map_err(unavailable)?;
        if format_file.read(&mut [0]).map_err(unavailable)? != 0 {
            return Err(RepositoryError::Corrupt);
        }
        let store = ObjectRepositoryFormat::from_canonical_bytes(&format)
            .map_err(|_| RepositoryError::Corrupt)?
            .0;
        let writer = WriterLock::acquire(root.join("writer-lock"))?;
        let mut repository = Self {
            parent: File::open(parent).map_err(unavailable)?,
            directory: directory_file(&root)?,
            objects: directory_file(&root.join("objects"))?,
            staging: directory_file(&root.join("staging"))?,
            root,
            store,
            _writer: writer,
            sequence: 0,
            recovery_required: true,
            #[cfg(test)]
            fault: None,
        };
        repository.recover()?;
        Ok(repository)
    }

    fn check_ready(&self) -> Result<(), RepositoryError> {
        if self.recovery_required {
            Err(RepositoryError::OutcomeUnknown)
        } else {
            Ok(())
        }
    }

    fn object_path(&self, id: ObjectId) -> PathBuf {
        self.root.join("objects").join(object_name(id))
    }

    fn stage(&mut self, id: ObjectId) -> Result<(PathBuf, File), RepositoryError> {
        loop {
            let sequence = self.sequence;
            self.sequence = sequence
                .checked_add(1)
                .ok_or(RepositoryError::CounterExhausted)?;
            let path = self
                .root
                .join("staging")
                .join(format!("{}.{sequence:016x}", object_name(id)));
            match OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok((path, file)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(RepositoryError::Unavailable),
            }
        }
    }

    fn publish_inner(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        object
            .validate()
            .map_err(|_| RepositoryError::InvalidTransaction)?;
        let bytes = object.to_canonical_bytes();
        let id = ObjectId::for_stored_object(&bytes);
        let target = self.object_path(id);
        if let Some(existing) = self.read(id)? {
            if existing != *object {
                return Err(RepositoryError::Corrupt);
            }
            regular_file(&target)?
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
            self.objects
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
            return Ok(id);
        }
        let (staged, mut file) = self.stage(id)?;
        file.write_all(&bytes)
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(test)]
        self.inject(tests::Boundary::Written)?;
        file.sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(test)]
        self.inject(tests::Boundary::FileSynced)?;
        // link is atomic and cannot replace an existing content address.
        match std::fs::hard_link(&staged, &target) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if self.read(id)?.as_ref() != Some(object) {
                    return Err(RepositoryError::Corrupt);
                }
                regular_file(&target)?
                    .sync_all()
                    .map_err(|_| RepositoryError::OutcomeUnknown)?;
            }
            Err(_) => return Err(RepositoryError::OutcomeUnknown),
        }
        #[cfg(test)]
        self.inject(tests::Boundary::Linked)?;
        self.objects
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(test)]
        self.inject(tests::Boundary::Published)?;
        std::fs::remove_file(staged).map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(test)]
        self.inject(tests::Boundary::Cleaned)?;
        self.staging
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        Ok(id)
    }

    fn remove_inner(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        // Corruption and symlinks remain evidence, not an invitation to erase
        // a surprising namespace entry. Already absent is an idempotent retry.
        let present = self.read(id)?.is_some();
        #[cfg(test)]
        self.inject(tests::Boundary::BeforeRemove)?;
        if present {
            std::fs::remove_file(self.object_path(id))
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        #[cfg(test)]
        self.inject(tests::Boundary::Removed)?;
        self.objects
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(test)]
        self.inject(tests::Boundary::RemovalSynced)?;
        Ok(())
    }

    fn finish_io<T>(&mut self, result: Result<T, RepositoryError>) -> Result<T, RepositoryError> {
        if matches!(
            result,
            Err(RepositoryError::Unavailable
                | RepositoryError::OutcomeUnknown
                | RepositoryError::Corrupt)
        ) {
            self.recovery_required = true;
        }
        result
    }
}

impl ObjectRepository for FileObjectRepository {
    fn store_id(&self) -> LocalStoreId {
        self.store
    }

    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.recovery_required = true;
        // Only synced files can enter objects/. Finish uncertain namespace
        // barriers, but preserve staging as unfinished-work evidence for GC.
        for directory in [&self.objects, &self.staging, &self.directory, &self.parent] {
            directory
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        self.recovery_required = false;
        Ok(())
    }

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        self.check_ready()?;
        let path = self.object_path(id);
        match path.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(RepositoryError::Unavailable),
            Ok(_) => {}
        }
        let mut bytes = Vec::new();
        regular_file(&path)?
            .read_to_end(&mut bytes)
            .map_err(unavailable)?;
        if ObjectId::for_stored_object(&bytes) != id {
            return Err(RepositoryError::Corrupt);
        }
        let object =
            CipherObjectV1::from_canonical_bytes(&bytes).map_err(|_| RepositoryError::Corrupt)?;
        Ok(Some(object))
    }

    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        self.check_ready()?;
        let result = self.publish_inner(object);
        self.finish_io(result)
    }

    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        self.check_ready()?;
        let result = self.remove_inner(id);
        self.finish_io(result)
    }
}

fn object_name(id: ObjectId) -> String {
    use std::fmt::Write;
    let mut name = String::with_capacity(64);
    for byte in id.as_bytes() {
        write!(name, "{byte:02x}").expect("writing to a String cannot fail");
    }
    name
}

fn regular_file(path: &Path) -> Result<File, RepositoryError> {
    if !path.symlink_metadata().map_err(unavailable)?.is_file() {
        return Err(RepositoryError::Corrupt);
    }
    File::open(path).map_err(unavailable)
}

fn directory_file(path: &Path) -> Result<File, RepositoryError> {
    if !path.symlink_metadata().map_err(unavailable)?.is_dir() {
        return Err(RepositoryError::Corrupt);
    }
    File::open(path).map_err(unavailable)
}

fn unavailable(_: std::io::Error) -> RepositoryError {
    RepositoryError::Unavailable
}

#[cfg(test)]
mod tests;
