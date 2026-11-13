use std::fs::{File, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use resource_core::repository::{Repository, RepositoryError, RepositoryTransaction, StoredRecord};
use resource_types::LocalRecordId;
use resource_types::codec::WireValue;
use resource_types::local::{EncryptedLocalRecordV1, RecordRevision};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

const APPLICATION_ID: u32 = 0x4e534c54;

/// Single-host writer on Unix. WAL/FULL, fullfsync where supported, and parent
/// directory barriers are required; another process fails rather than waits.
pub struct SqliteRepository {
    connection: Connection,
    directory: File,
    _writer: File,
    recovery_required: bool,
}

impl SqliteRepository {
    /// Parent directory creation and its permissions belong to the host.
    pub fn create(path: impl AsRef<Path>) -> Result<Self, RepositoryError> {
        Self::connect(path.as_ref(), true)
    }

    pub fn open(path: impl AsRef<Path>) -> Result<Self, RepositoryError> {
        Self::connect(path.as_ref(), false)
    }

    fn connect(path: &Path, create: bool) -> Result<Self, RepositoryError> {
        let (path, parent) = absolute_path(path, create)?;
        let directory = File::open(parent).map_err(|_| RepositoryError::Unavailable)?;
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".writer-lock");
        let writer = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(lock_path)
            .map_err(|_| RepositoryError::Unavailable)?;
        writer.try_lock().map_err(|_| RepositoryError::Busy)?;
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
