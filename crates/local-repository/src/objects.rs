use std::collections::BTreeMap;
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{LocalStoreId, ObjectId};
use replica_kernel::repository::{ObjectRepository, RepositoryError};

use crate::writer::WriterLock;

#[cfg(unix)]
type DirectoryHandle = File;

#[cfg(not(unix))]
struct DirectoryHandle;

#[cfg(not(unix))]
impl DirectoryHandle {
    fn sync_all(&self) -> std::io::Result<()> {
        Ok(())
    }
}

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
    parent: DirectoryHandle,
    directory: DirectoryHandle,
    objects: DirectoryHandle,
    staging: DirectoryHandle,
    _writer: WriterLock,
    sequence: u64,
    recovery_required: bool,
    #[cfg(all(test, target_os = "linux"))]
    fault: Option<(tests::Boundary, bool)>,
    #[cfg(all(test, target_os = "linux"))]
    recover_syncs: usize,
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
        let mut dir_builder = DirBuilder::new();
        #[cfg(unix)]
        dir_builder.mode(0o700);
        dir_builder.create(&root).map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                RepositoryError::Conflict
            } else {
                RepositoryError::Unavailable
            }
        })?;
        for name in ["objects", "staging"] {
            let mut sub_builder = DirBuilder::new();
            #[cfg(unix)]
            sub_builder.mode(0o700);
            sub_builder.create(root.join(name)).map_err(unavailable)?;
        }
        let mut format_opts = OpenOptions::new();
        format_opts.create_new(true).write(true);
        #[cfg(unix)]
        format_opts.mode(0o600);
        let mut format = format_opts.open(root.join("format")).map_err(unavailable)?;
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
            parent: directory_file(parent)?,
            directory: directory_file(&root)?,
            objects: directory_file(&root.join("objects"))?,
            staging: directory_file(&root.join("staging"))?,
            root,
            store,
            _writer: writer,
            sequence: 0,
            recovery_required: true,
            #[cfg(all(test, target_os = "linux"))]
            fault: None,
            #[cfg(all(test, target_os = "linux"))]
            recover_syncs: 0,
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
            let mut opts = OpenOptions::new();
            opts.create_new(true).read(true).write(true);
            #[cfg(unix)]
            opts.mode(0o600);
            match opts.open(&path) {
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
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::Written)?;
        file.sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::FileSynced)?;
        #[cfg(target_os = "linux")]
        {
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
            #[cfg(all(test, target_os = "linux"))]
            self.inject(tests::Boundary::Linked)?;
            self.objects
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
            #[cfg(all(test, target_os = "linux"))]
            self.inject(tests::Boundary::Published)?;
            std::fs::remove_file(staged).map_err(|_| RepositoryError::OutcomeUnknown)?;
            #[cfg(all(test, target_os = "linux"))]
            self.inject(tests::Boundary::Cleaned)?;
            self.staging
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        #[cfg(not(target_os = "linux"))]
        {
            #[cfg(any(target_vendor = "apple", target_os = "android", target_os = "redox"))]
            {
                let from_name = staged.file_name().ok_or(RepositoryError::Unavailable)?;
                let to_name = target.file_name().ok_or(RepositoryError::Unavailable)?;
                match rustix::fs::renameat_with(
                    &self.staging,
                    from_name,
                    &self.objects,
                    to_name,
                    rustix::fs::RenameFlags::NOREPLACE,
                ) {
                    Ok(()) => {}
                    Err(rustix::io::Errno::EXIST) => {
                        if self.read(id)?.as_ref() != Some(object) {
                            return Err(RepositoryError::Corrupt);
                        }
                        let _ = std::fs::remove_file(&staged);
                    }
                    Err(_) => return Err(RepositoryError::OutcomeUnknown),
                }
            }
            #[cfg(not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "android",
                target_os = "redox"
            )))]
            {
                match std::fs::hard_link(&staged, &target) {
                    Ok(()) => {
                        let _ = std::fs::remove_file(&staged);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        if self.read(id)?.as_ref() != Some(object) {
                            return Err(RepositoryError::Corrupt);
                        }
                        let _ = std::fs::remove_file(&staged);
                    }
                    Err(_) => return Err(RepositoryError::OutcomeUnknown),
                }
            }
            self.objects
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
            self.staging
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        Ok(id)
    }

    fn verify_existing_and_sync(
        &self,
        id: ObjectId,
        target: &Path,
        expected: &CipherObjectV1,
    ) -> Result<(), RepositoryError> {
        if self.read(id)?.as_ref() != Some(expected) {
            return Err(RepositoryError::Corrupt);
        }
        regular_file(target)?
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)
    }

    fn publish_batch_inner(
        &mut self,
        objects: &[&CipherObjectV1],
    ) -> Result<Vec<ObjectId>, RepositoryError> {
        if objects.is_empty() {
            return Ok(Vec::new());
        }

        const STAGE_SYNC_WINDOW: usize = 64;

        struct StagedObject<'a> {
            id: ObjectId,
            object: &'a CipherObjectV1,
            staged: PathBuf,
            target: PathBuf,
        }

        let mut ids = Vec::with_capacity(objects.len());
        let mut seen: BTreeMap<ObjectId, &CipherObjectV1> = BTreeMap::new();
        let mut deduped = Vec::with_capacity(objects.len());
        for &object in objects {
            object
                .validate()
                .map_err(|_| RepositoryError::InvalidTransaction)?;
            let bytes = object.to_canonical_bytes();
            let id = ObjectId::for_stored_object(&bytes);
            ids.push(id);
            if let Some(&prev) = seen.get(&id) {
                if prev != object {
                    return Err(RepositoryError::Corrupt);
                }
            } else {
                seen.insert(id, object);
                deduped.push((id, object, bytes));
            }
        }

        let mut any_existing = false;
        let mut to_stage = Vec::with_capacity(deduped.len());
        for (id, object, bytes) in deduped {
            let target = self.object_path(id);
            if let Some(existing) = self.read(id)? {
                if existing != *object {
                    return Err(RepositoryError::Corrupt);
                }
                regular_file(&target)?
                    .sync_all()
                    .map_err(|_| RepositoryError::OutcomeUnknown)?;
                any_existing = true;
            } else {
                to_stage.push((id, object, bytes, target));
            }
        }

        let mut newly_staged = Vec::with_capacity(to_stage.len());
        let mut pending = to_stage.into_iter().peekable();
        while pending.peek().is_some() {
            let mut open_files = Vec::with_capacity(STAGE_SYNC_WINDOW);
            for _ in 0..STAGE_SYNC_WINDOW {
                let Some((id, object, bytes, target)) = pending.next() else {
                    break;
                };
                let (staged, mut file) = self.stage(id)?;
                file.write_all(&bytes)
                    .map_err(|_| RepositoryError::OutcomeUnknown)?;
                open_files.push(file);
                newly_staged.push(StagedObject {
                    id,
                    object,
                    staged,
                    target,
                });
            }
            sync_files_batch(open_files)?;
        }

        if newly_staged.is_empty() {
            if any_existing {
                self.objects
                    .sync_all()
                    .map_err(|_| RepositoryError::OutcomeUnknown)?;
            }
            return Ok(ids);
        }

        for entry in &newly_staged {
            #[cfg(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "android",
                target_os = "redox"
            ))]
            {
                let from_name = entry
                    .staged
                    .file_name()
                    .ok_or(RepositoryError::Unavailable)?;
                let to_name = entry
                    .target
                    .file_name()
                    .ok_or(RepositoryError::Unavailable)?;
                match rustix::fs::renameat_with(
                    &self.staging,
                    from_name,
                    &self.objects,
                    to_name,
                    rustix::fs::RenameFlags::NOREPLACE,
                ) {
                    Ok(()) => {}
                    Err(rustix::io::Errno::EXIST) => {
                        self.verify_existing_and_sync(entry.id, &entry.target, entry.object)?;
                        let _ = std::fs::remove_file(&entry.staged);
                    }
                    Err(rustix::io::Errno::NOSYS | rustix::io::Errno::INVAL) => {
                        match std::fs::hard_link(&entry.staged, &entry.target) {
                            Ok(()) => {}
                            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                                self.verify_existing_and_sync(
                                    entry.id,
                                    &entry.target,
                                    entry.object,
                                )?;
                            }
                            Err(_) => return Err(RepositoryError::OutcomeUnknown),
                        }
                        let _ = std::fs::remove_file(&entry.staged);
                    }
                    Err(_) => return Err(RepositoryError::OutcomeUnknown),
                }
            }
            #[cfg(not(any(
                target_os = "linux",
                target_vendor = "apple",
                target_os = "android",
                target_os = "redox"
            )))]
            {
                match std::fs::hard_link(&entry.staged, &entry.target) {
                    Ok(()) => {}
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        self.verify_existing_and_sync(entry.id, &entry.target, entry.object)?;
                    }
                    Err(_) => return Err(RepositoryError::OutcomeUnknown),
                }
                let _ = std::fs::remove_file(&entry.staged);
            }
        }
        self.objects
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;

        Ok(ids)
    }

    fn remove_inner(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        // Corruption and symlinks remain evidence, not an invitation to erase
        // a surprising namespace entry. Already absent is an idempotent retry.
        let present = self.read(id)?.is_some();
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::BeforeRemove)?;
        if present {
            std::fs::remove_file(self.object_path(id))
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::Removed)?;
        self.objects
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(all(test, target_os = "linux"))]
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
        if !self.recovery_required {
            return Ok(());
        }
        // Only synced files can enter objects/. Finish uncertain namespace
        // barriers, but preserve staging as unfinished-work evidence for GC.
        for directory in [&self.objects, &self.staging, &self.directory, &self.parent] {
            directory
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        #[cfg(all(test, target_os = "linux"))]
        {
            self.recover_syncs += 1;
        }
        self.recovery_required = false;
        Ok(())
    }

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        self.check_ready()?;
        let path = self.object_path(id);
        let metadata = match path.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(RepositoryError::Unavailable),
            Ok(metadata) => metadata,
        };
        if !metadata.is_file() {
            return Err(RepositoryError::Corrupt);
        }
        let mut bytes = Vec::new();
        if let Ok(length) = usize::try_from(metadata.len()) {
            let _ = bytes.try_reserve_exact(length.saturating_add(1));
        }
        File::open(&path)
            .map_err(unavailable)?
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

    fn publish_batch(
        &mut self,
        objects: &[&CipherObjectV1],
    ) -> Result<Vec<ObjectId>, RepositoryError> {
        self.check_ready()?;
        let result = self.publish_batch_inner(objects);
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

fn directory_file(path: &Path) -> Result<DirectoryHandle, RepositoryError> {
    if !path.symlink_metadata().map_err(unavailable)?.is_dir() {
        return Err(RepositoryError::Corrupt);
    }
    #[cfg(unix)]
    {
        File::open(path).map_err(unavailable)
    }
    #[cfg(not(unix))]
    {
        Ok(DirectoryHandle)
    }
}

fn unavailable(_: std::io::Error) -> RepositoryError {
    RepositoryError::Unavailable
}

fn sync_files_batch(mut files: Vec<File>) -> Result<(), RepositoryError> {
    if files.len() <= 1 {
        for file in files {
            file.sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        return Ok(());
    }

    use std::sync::atomic::{AtomicBool, Ordering};

    let workers = files.len().min(16);
    let mut buckets: Vec<Vec<File>> = (0..workers).map(|_| Vec::new()).collect();
    for (idx, file) in files.drain(..).enumerate() {
        buckets[idx % workers].push(file);
    }
    let first_bucket = buckets.remove(0);
    let failed = AtomicBool::new(false);
    std::thread::scope(|scope| {
        for bucket in buckets {
            let failed_ref = &failed;
            scope.spawn(move || {
                for file in bucket {
                    if file.sync_all().is_err() {
                        failed_ref.store(true, Ordering::Relaxed);
                    }
                }
            });
        }
        for file in first_bucket {
            if file.sync_all().is_err() {
                failed.store(true, Ordering::Relaxed);
            }
        }
    });
    if failed.load(Ordering::Relaxed) {
        return Err(RepositoryError::OutcomeUnknown);
    }
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
