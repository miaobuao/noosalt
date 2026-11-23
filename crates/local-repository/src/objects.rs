use std::collections::{BTreeMap, BTreeSet};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{LocalStoreId, ObjectId};
use replica_kernel::repository::{ConcurrentObjectReader, ObjectRepository, RepositoryError};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::writer::WriterLock;

/// Canonical encoded objects at or below this threshold are stored inline in
/// `<root>/inline.sqlite` (WAL + FULL + INCREMENTAL vacuum) so small files and
/// manifests avoid OS inode explosion and per-file fsync/rename overhead.
/// Larger chunks (such as multi-chunk file data chunks >= 256 KiB) are stored
/// directly as flat files under `<root>/objects/`.
pub(crate) const INLINE_OBJECT_MAX_BYTES: usize = 64 * 1024;
const INLINE_DB_NAME: &str = "inline.sqlite";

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

/// Content-addressed object repository with one host writer: small objects
/// (`<= 64 KiB`, including manifests and small file chunks) live in a WAL
/// SQLite sidecar (`inline.sqlite`), while large chunks live as flat files
/// under `objects/`. No plaintext, DEKs, or resource names enter this adapter.
pub struct FileObjectRepository {
    root: PathBuf,
    store: LocalStoreId,
    parent: DirectoryHandle,
    directory: DirectoryHandle,
    objects: DirectoryHandle,
    staging: DirectoryHandle,
    inline_db: Connection,
    inline_path: PathBuf,
    #[cfg(unix)]
    inline_wal_path: PathBuf,
    #[cfg(unix)]
    synced_inline_wal_id: Option<(u64, u64)>,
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
        let inline_path = root.join(INLINE_DB_NAME);
        let inline_db = open_inline_db(&inline_path)?;
        #[cfg(unix)]
        let inline_wal_path = {
            let mut wal = inline_path.as_os_str().to_os_string();
            wal.push("-wal");
            PathBuf::from(wal)
        };
        let mut repository = Self {
            parent: directory_file(parent)?,
            directory: directory_file(&root)?,
            objects: directory_file(&root.join("objects"))?,
            staging: directory_file(&root.join("staging"))?,
            inline_db,
            inline_path,
            #[cfg(unix)]
            inline_wal_path,
            #[cfg(unix)]
            synced_inline_wal_id: None,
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

    fn check_inline_file(&self) -> Result<(), RepositoryError> {
        let meta = self
            .inline_path
            .symlink_metadata()
            .map_err(|_| RepositoryError::Corrupt)?;
        if !meta.is_file() {
            return Err(RepositoryError::Corrupt);
        }
        Ok(())
    }

    fn sync_inline_wal_directory(&mut self) -> Result<(), RepositoryError> {
        #[cfg(unix)]
        {
            match self.inline_wal_path.symlink_metadata() {
                Ok(meta) if meta.is_file() => {
                    let wal_id = (meta.dev(), meta.ino());
                    if self.synced_inline_wal_id != Some(wal_id) {
                        self.directory
                            .sync_all()
                            .map_err(|_| RepositoryError::OutcomeUnknown)?;
                        self.synced_inline_wal_id = Some(wal_id);
                    }
                }
                Ok(_) => return Err(RepositoryError::Corrupt),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    self.synced_inline_wal_id = None;
                }
                Err(_) => return Err(RepositoryError::OutcomeUnknown),
            }
        }
        Ok(())
    }

    fn drain_inline_vacuum(&self) {
        if let Ok(mut stmt) = self.inline_db.prepare("PRAGMA incremental_vacuum")
            && let Ok(mut rows) = stmt.query([])
        {
            while matches!(rows.next(), Ok(Some(_))) {}
        }
    }

    fn read_inline(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        let mut stmt = self
            .inline_db
            .prepare("SELECT data FROM objects WHERE id = ?1")
            .map_err(map_inline_error)?;
        let bytes: Option<Vec<u8>> = stmt
            .query_row([id.as_bytes().as_slice()], |row| row.get(0))
            .optional()
            .map_err(map_inline_error)?;
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        if ObjectId::for_stored_object(&bytes) != id {
            return Err(RepositoryError::Corrupt);
        }
        let object =
            CipherObjectV1::from_canonical_bytes(&bytes).map_err(|_| RepositoryError::Corrupt)?;
        Ok(Some(object))
    }

    fn read_loose(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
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
            #[expect(
                clippy::let_underscore_must_use,
                reason = "preallocation hint only; read_to_end handles exact growth and IO errors"
            )]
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
        if bytes.len() <= INLINE_OBJECT_MAX_BYTES {
            if let Some(existing) = self.read(id)? {
                if existing != *object {
                    return Err(RepositoryError::Corrupt);
                }
                return Ok(id);
            }
            self.check_inline_file()?;
            let pending = self
                .inline_db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_inline_error)?;
            {
                let mut insert = pending
                    .prepare("INSERT INTO objects (id, data) VALUES (?1, ?2)")
                    .map_err(map_inline_error)?;
                insert
                    .execute(params![id.as_bytes().as_slice(), bytes.as_slice()])
                    .map_err(map_inline_error)?;
            }
            pending
                .commit()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
            self.sync_inline_wal_directory()?;
            return Ok(id);
        }
        let target = self.object_path(id);
        if let Some(existing) = self.read(id)? {
            if existing != *object {
                return Err(RepositoryError::Corrupt);
            }
            if target.symlink_metadata().is_ok() {
                regular_file(&target)?
                    .sync_all()
                    .map_err(|_| RepositoryError::OutcomeUnknown)?;
                self.objects
                    .sync_all()
                    .map_err(|_| RepositoryError::OutcomeUnknown)?;
            }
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
                        remove_staged_best_effort(&staged);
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
                    Ok(()) => remove_staged_best_effort(&staged),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        if self.read(id)?.as_ref() != Some(object) {
                            return Err(RepositoryError::Corrupt);
                        }
                        remove_staged_best_effort(&staged);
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

        let mut any_existing_loose = false;
        let mut inline_to_write = Vec::new();
        let mut to_stage = Vec::new();
        for (id, object, bytes) in deduped {
            if let Some(existing) = self.read(id)? {
                if existing != *object {
                    return Err(RepositoryError::Corrupt);
                }
                if bytes.len() > INLINE_OBJECT_MAX_BYTES {
                    let target = self.object_path(id);
                    if target.symlink_metadata().is_ok() {
                        regular_file(&target)?
                            .sync_all()
                            .map_err(|_| RepositoryError::OutcomeUnknown)?;
                        any_existing_loose = true;
                    }
                }
            } else if bytes.len() <= INLINE_OBJECT_MAX_BYTES {
                inline_to_write.push((id, bytes));
            } else {
                let target = self.object_path(id);
                to_stage.push((id, object, bytes, target));
            }
        }

        if !inline_to_write.is_empty() {
            self.check_inline_file()?;
            let pending = self
                .inline_db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_inline_error)?;
            {
                let mut insert = pending
                    .prepare("INSERT INTO objects (id, data) VALUES (?1, ?2)")
                    .map_err(map_inline_error)?;
                for (id, bytes) in &inline_to_write {
                    insert
                        .execute(params![id.as_bytes().as_slice(), bytes.as_slice()])
                        .map_err(map_inline_error)?;
                }
            }
            pending
                .commit()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
            self.sync_inline_wal_directory()?;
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
            if any_existing_loose {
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
                        remove_staged_best_effort(&entry.staged);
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
                        remove_staged_best_effort(&entry.staged);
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
                remove_staged_best_effort(&entry.staged);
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
        let inline_present = self.read_inline(id)?.is_some();
        let loose_present = self.read_loose(id)?.is_some();
        if inline_present {
            self.check_inline_file()?;
            let pending = self
                .inline_db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_inline_error)?;
            pending
                .prepare("DELETE FROM objects WHERE id = ?1")
                .map_err(map_inline_error)?
                .execute([id.as_bytes().as_slice()])
                .map_err(map_inline_error)?;
            pending
                .commit()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
            self.drain_inline_vacuum();
            self.sync_inline_wal_directory()?;
            if !loose_present {
                return Ok(());
            }
        }
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::BeforeRemove)?;
        if loose_present {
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

    fn remove_batch_inner(&mut self, ids: &[ObjectId]) -> Result<(), RepositoryError> {
        if ids.is_empty() {
            return Ok(());
        }
        let unique: BTreeSet<ObjectId> = ids.iter().copied().collect();
        let mut inline_ids = Vec::new();
        let mut loose_ids = Vec::new();
        for id in unique {
            if self.read_inline(id)?.is_some() {
                inline_ids.push(id);
            }
            if self.read_loose(id)?.is_some() {
                loose_ids.push(id);
            }
        }
        if !inline_ids.is_empty() {
            self.check_inline_file()?;
            let pending = self
                .inline_db
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_inline_error)?;
            {
                let mut delete = pending
                    .prepare("DELETE FROM objects WHERE id = ?1")
                    .map_err(map_inline_error)?;
                for id in &inline_ids {
                    delete
                        .execute([id.as_bytes().as_slice()])
                        .map_err(map_inline_error)?;
                }
            }
            pending
                .commit()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
            self.drain_inline_vacuum();
            checkpoint_wal_best_effort(&self.inline_db);
            #[cfg(unix)]
            {
                self.synced_inline_wal_id = None;
            }
            self.sync_inline_wal_directory()?;
        }
        if !loose_ids.is_empty() {
            for id in &loose_ids {
                std::fs::remove_file(self.object_path(*id))
                    .map_err(|_| RepositoryError::OutcomeUnknown)?;
            }
            self.objects
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        Ok(())
    }

    fn finish_io<T>(&mut self, result: Result<T, RepositoryError>) -> Result<T, RepositoryError> {
        if matches!(
            result,
            Err(RepositoryError::Unavailable
                | RepositoryError::OutcomeUnknown
                | RepositoryError::Corrupt)
        ) {
            #[cfg(unix)]
            {
                self.synced_inline_wal_id = None;
            }
            self.recovery_required = true;
        }
        result
    }
}

fn remove_staged_best_effort(path: &Path) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "target object is already published; unlinking the staging path is best-effort cleanup"
    )]
    let _ = std::fs::remove_file(path);
}

fn checkpoint_wal_best_effort(conn: &Connection) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "WAL checkpoint truncation is best-effort compaction; concurrent readers may keep WAL busy"
    )]
    let _ = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        row.get::<_, u32>(0)
    });
}

impl Drop for FileObjectRepository {
    fn drop(&mut self) {
        if !self.recovery_required {
            checkpoint_wal_best_effort(&self.inline_db);
        }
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
        self.check_inline_file()?;
        self.inline_db
            .query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |row| {
                row.get::<_, u32>(0)
            })
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(unix)]
        {
            self.synced_inline_wal_id = None;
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
        if let Some(object) = self.read_inline(id)? {
            return Ok(Some(object));
        }
        self.read_loose(id)
    }

    fn concurrent_reader(&self) -> Option<Box<dyn ConcurrentObjectReader + Send>> {
        if self.recovery_required {
            return None;
        }
        let meta = self.inline_path.symlink_metadata().ok()?;
        if !meta.is_file() {
            return None;
        }
        let inline_db = Connection::open_with_flags(
            &self.inline_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .ok()?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "busy_timeout is an advisory contention hint for read-only snapshot connections"
        )]
        let _ = inline_db.busy_timeout(Duration::from_millis(50));
        Some(Box::new(FileObjectReader {
            root: self.root.clone(),
            store: self.store,
            inline_db,
        }))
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

    fn remove_batch(&mut self, ids: &[ObjectId]) -> Result<(), RepositoryError> {
        self.check_ready()?;
        let result = self.remove_batch_inner(ids);
        self.finish_io(result)
    }
}

struct FileObjectReader {
    root: PathBuf,
    store: LocalStoreId,
    inline_db: Connection,
}

impl ConcurrentObjectReader for FileObjectReader {
    fn store_id(&self) -> LocalStoreId {
        self.store
    }

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        let mut stmt = self
            .inline_db
            .prepare("SELECT data FROM objects WHERE id = ?1")
            .map_err(map_inline_error)?;
        let inline_bytes: Option<Vec<u8>> = stmt
            .query_row([id.as_bytes().as_slice()], |row| row.get(0))
            .optional()
            .map_err(map_inline_error)?;
        if let Some(bytes) = inline_bytes {
            if ObjectId::for_stored_object(&bytes) != id {
                return Err(RepositoryError::Corrupt);
            }
            let object = CipherObjectV1::from_canonical_bytes(&bytes)
                .map_err(|_| RepositoryError::Corrupt)?;
            return Ok(Some(object));
        }
        let path = self.root.join("objects").join(object_name(id));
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
            #[expect(
                clippy::let_underscore_must_use,
                reason = "preallocation hint only; read_to_end handles exact growth and IO errors"
            )]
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
}

fn open_inline_db(path: &Path) -> Result<Connection, RepositoryError> {
    let existed = match path.symlink_metadata() {
        Ok(meta) => {
            if !meta.is_file() {
                return Err(RepositoryError::Corrupt);
            }
            true
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut opts = OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            opts.mode(0o600);
            opts.open(path).map_err(unavailable)?;
            false
        }
        Err(_) => return Err(RepositoryError::Unavailable),
    };
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(map_inline_error)?;
    connection
        .busy_timeout(Duration::ZERO)
        .map_err(map_inline_error)?;
    if !existed {
        connection
            .execute_batch("PRAGMA auto_vacuum = INCREMENTAL;")
            .map_err(map_inline_error)?;
    }
    connection
        .execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA fullfsync = ON;
             PRAGMA temp_store = MEMORY;
             PRAGMA cache_size = -8000;
             CREATE TABLE IF NOT EXISTS objects (
                 id BLOB PRIMARY KEY NOT NULL CHECK(length(id) = 32),
                 data BLOB NOT NULL
             ) STRICT, WITHOUT ROWID;",
        )
        .map_err(map_inline_error)?;
    let journal_mode: String = connection
        .query_row("PRAGMA journal_mode", [], |row| row.get(0))
        .map_err(map_inline_error)?;
    let synchronous: u8 = connection
        .query_row("PRAGMA synchronous", [], |row| row.get(0))
        .map_err(map_inline_error)?;
    if !journal_mode.eq_ignore_ascii_case("wal") || synchronous != 2 {
        return Err(RepositoryError::Unavailable);
    }
    Ok(connection)
}

fn map_inline_error(error: rusqlite::Error) -> RepositoryError {
    match error {
        rusqlite::Error::SqliteFailure(code, _) => match code.code {
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                RepositoryError::Busy
            }
            rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase => {
                RepositoryError::Corrupt
            }
            rusqlite::ErrorCode::ConstraintViolation => RepositoryError::Conflict,
            _ => RepositoryError::Unavailable,
        },
        _ => RepositoryError::Unavailable,
    }
}

fn object_name(id: ObjectId) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut name = String::with_capacity(64);
    for &byte in id.as_bytes() {
        name.push(char::from(HEX[usize::from(byte >> 4)]));
        name.push(char::from(HEX[usize::from(byte & 0x0f)]));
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
