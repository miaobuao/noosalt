use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use resource_core::repository::{Repository, RepositoryError, RepositoryTransaction, StoredRecord};
use resource_types::codec::WireValue;
use resource_types::local::{EncryptedLocalRecordV1, RecordRevision};
use resource_types::{LocalRecordId, LocalStoreId};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::writer::WriterLock;

mod installation;
use installation::InstallationMetadata;

const APPLICATION_ID: u32 = 0x4e534c54;

/// Single-host writer on Unix. WAL/FULL, fullfsync where supported, and parent
/// directory barriers are required; another process fails rather than waits.
pub struct SqliteRepository {
    connection: Connection,
    directory: File,
    _writer: WriterLock,
    installation: InstallationMetadata,
    recovery_required: bool,
}

/// Holds the physical writer before platform key protection, without creating
/// a database or claiming a completed installation. Drop abandons reservation;
/// create transfers this same lock into the original SQLite initialization.
#[must_use = "hold until platform protection completes, then create or drop"]
pub struct SqliteCreateReservation {
    access: RepositoryAccess,
}

impl SqliteCreateReservation {
    /// Read and finish the public identity's durability barrier before platform
    /// provisioning. None is not proof that an installation never existed.
    pub fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        self.access.installation.read(&self.access.directory)
    }

    /// Bind before asking a platform to protect K_store. Reuse an existing
    /// identity; never replace it, infer a bootstrap phase or create a database.
    pub fn bind_installation(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        match std::fs::symlink_metadata(&self.access.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err(RepositoryError::Conflict),
            Err(_) => return Err(RepositoryError::Unavailable),
        }
        self.access.installation.bind(store, &self.access.directory)
    }

    pub fn create(self) -> Result<SqliteRepository, RepositoryError> {
        self.access.installation.check(&self.access.directory)?;
        SqliteRepository::connect(self.access, true)
    }
}

struct RepositoryAccess {
    path: PathBuf,
    directory: File,
    writer: WriterLock,
    installation: InstallationMetadata,
}

impl RepositoryAccess {
    fn acquire(path: &Path, create: bool) -> Result<Self, RepositoryError> {
        let (path, parent) = absolute_path(path, create)?;
        let directory = File::open(parent).map_err(|_| RepositoryError::Unavailable)?;
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".writer-lock");
        let writer = WriterLock::acquire(lock_path)?;
        let installation = InstallationMetadata::new(&path);
        Ok(Self {
            path,
            directory,
            writer,
            installation,
        })
    }
}

impl SqliteRepository {
    /// Parent directory creation and its permissions belong to the host.
    pub fn create(path: impl AsRef<Path>) -> Result<Self, RepositoryError> {
        Self::reserve_create(path)?.create()
    }

    /// Reserve before provisioning K_store, including across separate session
    /// buses. Existing, partial or symlinked leaves are never reinitialized.
    /// Only the writer-lock file may be created; no database/WAL is opened.
    pub fn reserve_create(
        path: impl AsRef<Path>,
    ) -> Result<SqliteCreateReservation, RepositoryError> {
        let access = RepositoryAccess::acquire(path.as_ref(), true)?;
        match std::fs::symlink_metadata(&access.path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(SqliteCreateReservation { access })
            }
            Ok(_) => Err(RepositoryError::Conflict),
            Err(_) => Err(RepositoryError::Unavailable),
        }
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, RepositoryError> {
        Self::connect(RepositoryAccess::acquire(path.as_ref(), false)?, false)
    }

    /// A public platform-key locator, never authority or an initialization
    /// receipt. Existing installations must not generate a key when absent.
    pub fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        self.installation.read(&self.directory)
    }

    fn connect(access: RepositoryAccess, create: bool) -> Result<Self, RepositoryError> {
        let RepositoryAccess {
            path,
            directory,
            writer,
            installation,
        } = access;
        if create {
            OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(&path)
                .map_err(|error| match error.kind() {
                    std::io::ErrorKind::AlreadyExists => RepositoryError::Conflict,
                    _ => RepositoryError::Unavailable,
                })?;
        }
        let mut connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(map_error)?;
        connection.busy_timeout(Duration::ZERO).map_err(map_error)?;
        if !create {
            let application: u32 = connection
                .pragma_query_value(None, "application_id", |row| row.get(0))
                .map_err(map_error)?;
            let schema: u32 = connection
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .map_err(map_error)?;
            if application != APPLICATION_ID || schema != 1 {
                return Err(RepositoryError::Corrupt);
            }
        }
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;
                 PRAGMA fullfsync=ON;
                 PRAGMA checkpoint_fullfsync=ON;
                 PRAGMA temp_store=MEMORY;
                 PRAGMA trusted_schema=OFF;",
            )
            .map_err(map_error)?;
        let mode: String = connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(map_error)?;
        let synchronous: u8 = connection
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .map_err(map_error)?;
        if mode != "wal" || synchronous != 2 {
            return Err(RepositoryError::Unavailable);
        }
        if create {
            let transaction = connection
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_error)?;
            transaction
                .execute_batch(
                    "CREATE TABLE records (
                         key BLOB PRIMARY KEY NOT NULL CHECK(length(key) = 32),
                         revision BLOB NOT NULL CHECK(length(revision) = 8),
                         value BLOB NOT NULL
                     ) STRICT, WITHOUT ROWID;
                     PRAGMA user_version=1;",
                )
                .map_err(map_error)?;
            transaction
                .pragma_update(None, "application_id", APPLICATION_ID)
                .map_err(map_error)?;
            transaction
                .commit()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        let mut repository = Self {
            connection,
            directory,
            _writer: writer,
            installation,
            recovery_required: true,
        };
        repository.recover()?;
        Ok(repository)
    }
}

impl Repository for SqliteRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.recovery_required = true;
        // A readable WAL frame is not yet evidence that a previous failed
        // fsync/namespace barrier completed. Finish a FULL checkpoint first.
        let busy: u32 = self
            .connection
            .query_row("PRAGMA wal_checkpoint(FULL)", [], |row| row.get(0))
            .map_err(map_error)?;
        if busy != 0 {
            return Err(RepositoryError::Busy);
        }
        self.directory
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        self.recovery_required = false;
        Ok(())
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        if self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let row: Option<(Vec<u8>, Vec<u8>)> = self
            .connection
            .query_row(
                "SELECT revision, value FROM records WHERE key = ?1",
                [key.as_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(map_error)?;
        row.map(|(revision, value)| {
            Ok(StoredRecord {
                revision: decode_revision(&revision)?,
                value: EncryptedLocalRecordV1::from_canonical_bytes(&value)
                    .map_err(|_| RepositoryError::Corrupt)?,
            })
        })
        .transpose()
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        if self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let result = self.write(transaction);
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

impl SqliteRepository {
    fn write(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        transaction.validate()?;
        let pending = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_error)?;
        if transaction.require_empty {
            let exists: bool = pending
                .query_row("SELECT EXISTS(SELECT 1 FROM records)", [], |row| row.get(0))
                .map_err(map_error)?;
            if exists {
                return Err(RepositoryError::Conflict);
            }
        }
        for write in &transaction.writes {
            let current: Option<Vec<u8>> = pending
                .query_row(
                    "SELECT revision FROM records WHERE key = ?1",
                    [write.key.as_bytes().as_slice()],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_error)?;
            let current = current.as_deref().map(decode_revision).transpose()?;
            if current != write.expected {
                return Err(RepositoryError::Conflict);
            }
        }
        for write in &transaction.writes {
            pending.execute(
                "INSERT INTO records (key, revision, value) VALUES (?1, ?2, ?3)
                 ON CONFLICT(key) DO UPDATE SET revision = excluded.revision, value = excluded.value",
                params![write.key.as_bytes().as_slice(), write.revision()?.get().to_be_bytes().as_slice(),
                    write.value.to_canonical_bytes()],
            ).map_err(map_error)?;
        }
        pending
            .commit()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        // A newly created/recreated WAL name must be durable before a workflow
        // can acknowledge its commit, even when SQLite has synced its contents.
        self.directory
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)
    }
}

fn absolute_path(path: &Path, create: bool) -> Result<(PathBuf, PathBuf), RepositoryError> {
    if !create {
        let path = path
            .canonicalize()
            .map_err(|_| RepositoryError::Unavailable)?;
        let metadata = path.metadata().map_err(|_| RepositoryError::Unavailable)?;
        // SQLite WAL and our writer lock must use one physical namespace.
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(RepositoryError::Unavailable);
        }
        let parent = path
            .parent()
            .ok_or(RepositoryError::Unavailable)?
            .to_path_buf();
        return Ok((path, parent));
    }
    let filename = path.file_name().ok_or(RepositoryError::Unavailable)?;
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent
        .canonicalize()
        .map_err(|_| RepositoryError::Unavailable)?;
    Ok((parent.join(filename), parent))
}

fn decode_revision(bytes: &[u8]) -> Result<RecordRevision, RepositoryError> {
    let bytes = bytes.try_into().map_err(|_| RepositoryError::Corrupt)?;
    RecordRevision::from_u64(u64::from_be_bytes(bytes)).ok_or(RepositoryError::Corrupt)
}

fn map_error(error: rusqlite::Error) -> RepositoryError {
    if let rusqlite::Error::SqliteFailure(error, _) = error {
        match error.code {
            rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                return RepositoryError::Busy;
            }
            rusqlite::ErrorCode::DatabaseCorrupt | rusqlite::ErrorCode::NotADatabase => {
                return RepositoryError::Corrupt;
            }
            _ => {}
        }
    }
    RepositoryError::Unavailable
}
