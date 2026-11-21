use std::fs::File;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[cfg(unix)]
pub(super) type DirectoryHandle = File;

#[cfg(not(unix))]
pub(super) struct DirectoryHandle;

#[cfg(not(unix))]
impl DirectoryHandle {
    pub(super) fn sync_all(&self) -> std::io::Result<()> {
        Ok(())
    }
}

fn open_directory(path: &Path) -> Result<DirectoryHandle, RepositoryError> {
    #[cfg(unix)]
    {
        File::open(path).map_err(|_| RepositoryError::Unavailable)
    }
    #[cfg(not(unix))]
    {
        let meta = std::fs::symlink_metadata(path).map_err(|_| RepositoryError::Unavailable)?;
        if !meta.is_dir() {
            return Err(RepositoryError::Unavailable);
        }
        Ok(DirectoryHandle)
    }
}

use protocol_types::codec::WireValue;
use protocol_types::local::{EncryptedLocalRecordV1, RecordRevision};
use protocol_types::{LocalRecordId, LocalStoreId};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::writer::WriterLock;

mod installation;
use installation::InstallationMetadata;
mod bootstrap;
mod immutable;
use bootstrap::BootstrapMetadata;

mod lifecycle;
pub use lifecycle::SqliteInstallationRepository;

mod creation;
pub use creation::{SqliteCreateFailure, SqliteCreateReservation};

mod opening;
pub use opening::{SqliteOpenFailure, SqliteOpenReservation};

const APPLICATION_ID: u32 = 0x4e534c54;

/// A physical namespace observed under its single writer, not permission to
/// provision a key, initialize an encrypted session or replace missing data.
pub enum SqliteInstallation {
    /// No main database or final SQLite sidecars. Other installation evidence
    /// may still exist; this is not proof that the installation is new.
    Unformatted(SqliteCreateReservation),
    /// An existing physical file, not yet a validated or decrypted database.
    Existing(SqliteOpenReservation),
}

/// Single-host writer on Unix. WAL/FULL, fullfsync where supported, and parent
/// directory barriers are required; another process fails rather than waits.
pub struct SqliteRepository {
    connection: Connection,
    path: PathBuf,
    file: File,
    directory: DirectoryHandle,
    _writer: WriterLock,
    installation: InstallationMetadata,
    bootstrap: BootstrapMetadata,
    recovery_required: bool,
    rejected: bool,
}

struct RepositoryAccess {
    path: PathBuf,
    directory: DirectoryHandle,
    writer: WriterLock,
    installation: InstallationMetadata,
    bootstrap: BootstrapMetadata,
}

impl RepositoryAccess {
    fn acquire(path: &Path, create: bool) -> Result<Self, RepositoryError> {
        let (path, parent) = absolute_path(path, create)?;
        let directory = open_directory(&parent)?;
        let mut lock_path = path.as_os_str().to_os_string();
        lock_path.push(".writer-lock");
        let writer = WriterLock::acquire(lock_path)?;
        let installation = InstallationMetadata::new(&path);
        let bootstrap = BootstrapMetadata::new(&path);
        Ok(Self {
            path,
            directory,
            writer,
            installation,
            bootstrap,
        })
    }

    fn database_file(&self) -> Result<File, RepositoryError> {
        #[cfg(unix)]
        let file = {
            let fd = rustix::fs::openat(
                &self.directory,
                self.path.file_name().ok_or(RepositoryError::Unavailable)?,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK,
                rustix::fs::Mode::empty(),
            )
            .map_err(|error| match error {
                rustix::io::Errno::NOENT | rustix::io::Errno::LOOP => RepositoryError::Corrupt,
                _ => RepositoryError::Unavailable,
            })?;
            File::from(fd)
        };
        #[cfg(not(unix))]
        let file = {
            let meta = self
                .path
                .symlink_metadata()
                .map_err(|error| match error.kind() {
                    std::io::ErrorKind::NotFound => RepositoryError::Corrupt,
                    _ => RepositoryError::Unavailable,
                })?;
            if !meta.is_file() {
                return Err(RepositoryError::Corrupt);
            }
            File::open(&self.path).map_err(|_| RepositoryError::Unavailable)?
        };
        check_file(&file, &self.path)?;
        Ok(file)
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
        creation::check_vacant(&access.path)?;
        Ok(SqliteCreateReservation::new(access))
    }

    /// Discover without a release/reacquire gap before platform interaction.
    /// An existing or unknown file can never become an unformatted result on
    /// this call. Missing metadata never authorizes a new installation.
    pub fn discover(path: impl AsRef<Path>) -> Result<SqliteInstallation, RepositoryError> {
        let path = path.as_ref();
        let existing = match path.symlink_metadata() {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return Err(RepositoryError::Unavailable),
        };
        let access = RepositoryAccess::acquire(path, !existing)?;
        if existing {
            return SqliteOpenReservation::new(access).map(SqliteInstallation::Existing);
        }
        match access.path.symlink_metadata() {
            Ok(metadata) if is_regular_physical(&metadata) => {
                SqliteOpenReservation::new(access).map(SqliteInstallation::Existing)
            }
            Ok(_) => Err(RepositoryError::Conflict),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                creation::check_vacant(&access.path)?;
                Ok(SqliteInstallation::Unformatted(
                    SqliteCreateReservation::new(access),
                ))
            }
            Err(_) => Err(RepositoryError::Unavailable),
        }
    }

    pub fn reserve_open(path: impl AsRef<Path>) -> Result<SqliteOpenReservation, RepositoryError> {
        SqliteOpenReservation::new(RepositoryAccess::acquire(path.as_ref(), false)?)
    }

    /// One-shot convenience. Retain reserve_open().finish() failures when the
    /// startup workflow must preserve its writer and installation observations.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, RepositoryError> {
        Self::reserve_open(path)?
            .finish()
            .map_err(|failure| failure.into_error())
    }

    /// A public platform-key locator, never authority or an initialization
    /// receipt. Existing installations must not generate a key when absent.
    pub fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        self.installation.read(&self.directory)
    }

    fn from_connection(connection: Connection, access: RepositoryAccess, file: File) -> Self {
        let RepositoryAccess {
            directory,
            writer,
            installation,
            bootstrap,
            path,
        } = access;
        Self {
            connection,
            path,
            file,
            directory,
            _writer: writer,
            installation,
            bootstrap,
            recovery_required: true,
            rejected: false,
        }
    }

    fn open_connection(path: &Path) -> Result<Connection, RepositoryError> {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(map_error)?;
        connection.busy_timeout(Duration::ZERO).map_err(map_error)?;
        let application: u32 = connection
            .pragma_query_value(None, "application_id", |row| row.get(0))
            .map_err(map_error)?;
        let schema: u32 = connection
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(map_error)?;
        if application != APPLICATION_ID || schema != 1 {
            return Err(RepositoryError::Corrupt);
        }
        connection
            .execute_batch(
                "PRAGMA journal_mode=WAL;
                 PRAGMA synchronous=FULL;
                 PRAGMA fullfsync=ON;
                 PRAGMA checkpoint_fullfsync=ON;
                 PRAGMA temp_store=MEMORY;
                 PRAGMA trusted_schema=OFF;
                 PRAGMA cache_size=-32768;",
            )
            .map_err(map_error)?;
        let _ = connection.execute_batch("PRAGMA mmap_size = 268435456;");
        let mode: String = connection
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(map_error)?;
        let synchronous: u8 = connection
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .map_err(map_error)?;
        if mode != "wal" || synchronous != 2 {
            return Err(RepositoryError::Unavailable);
        }
        Ok(connection)
    }
}

impl Repository for SqliteRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.recovery_required = true;
        self.check_physical_file()?;
        self.installation.check(&self.directory)?;
        self.bootstrap.check(&self.directory)?;
        recover_connection(&self.connection, &self.directory)?;
        self.recovery_required = false;
        Ok(())
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        if self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let mut stmt = self
            .connection
            .prepare("SELECT revision, value FROM records WHERE key = ?1")
            .map_err(map_error)?;
        let row: Option<(Vec<u8>, Vec<u8>)> = stmt
            .query_row([key.as_bytes().as_slice()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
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
        self.check_physical_file()?;
        let pending = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_error)?;
        if transaction.require_empty {
            let mut stmt = pending
                .prepare("SELECT EXISTS(SELECT 1 FROM records)")
                .map_err(map_error)?;
            let exists: bool = stmt.query_row([], |row| row.get(0)).map_err(map_error)?;
            if exists {
                return Err(RepositoryError::Conflict);
            }
        }
        {
            let mut select_rev = pending
                .prepare("SELECT revision FROM records WHERE key = ?1")
                .map_err(map_error)?;
            for write in &transaction.writes {
                let current: Option<Vec<u8>> = select_rev
                    .query_row([write.key.as_bytes().as_slice()], |row| row.get(0))
                    .optional()
                    .map_err(map_error)?;
                let current = current.as_deref().map(decode_revision).transpose()?;
                if current != write.expected {
                    return Err(RepositoryError::Conflict);
                }
            }
        }
        {
            let mut upsert = pending
                .prepare(
                    "INSERT INTO records (key, revision, value) VALUES (?1, ?2, ?3)
                     ON CONFLICT(key) DO UPDATE SET revision = excluded.revision, value = excluded.value",
                )
                .map_err(map_error)?;
            for write in &transaction.writes {
                upsert
                    .execute(params![
                        write.key.as_bytes().as_slice(),
                        write.revision()?.get().to_be_bytes().as_slice(),
                        write.value.to_canonical_bytes()
                    ])
                    .map_err(map_error)?;
            }
        }
        pending
            .commit()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        // A newly created/recreated WAL name must be durable before a workflow
        // can acknowledge its commit, even when SQLite has synced its contents.
        self.directory
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        self.check_physical_file()
    }

    fn check_physical_file(&mut self) -> Result<(), RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        let result = check_file(&self.file, &self.path);
        if result == Err(RepositoryError::Corrupt) {
            self.rejected = true;
        }
        result
    }
}

fn recover_connection(
    connection: &Connection,
    directory: &DirectoryHandle,
) -> Result<(), RepositoryError> {
    // A readable WAL frame is not evidence that the previous file/namespace
    // barrier completed. Creation and ordinary recovery use the same barrier.
    let busy: u32 = connection
        .query_row("PRAGMA wal_checkpoint(FULL)", [], |row| row.get(0))
        .map_err(map_error)?;
    if busy != 0 {
        return Err(RepositoryError::Busy);
    }
    directory
        .sync_all()
        .map_err(|_| RepositoryError::OutcomeUnknown)
}

fn check_file(file: &File, path: &Path) -> Result<(), RepositoryError> {
    let metadata = path
        .symlink_metadata()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => RepositoryError::Corrupt,
            _ => RepositoryError::Unavailable,
        })?;
    if same_file(file, &metadata)? {
        Ok(())
    } else {
        Err(RepositoryError::Corrupt)
    }
}

fn is_regular_physical(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        metadata.is_file() && metadata.nlink() == 1
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

fn same_file(file: &File, metadata: &std::fs::Metadata) -> Result<bool, RepositoryError> {
    let expected = file.metadata().map_err(|_| RepositoryError::Unavailable)?;
    #[cfg(unix)]
    {
        Ok(metadata.is_file()
            && metadata.nlink() == 1
            && expected.dev() == metadata.dev()
            && expected.ino() == metadata.ino())
    }
    #[cfg(not(unix))]
    {
        Ok(expected.is_file() && metadata.is_file())
    }
}

fn absolute_path(path: &Path, create: bool) -> Result<(PathBuf, PathBuf), RepositoryError> {
    if !create {
        let path = path
            .canonicalize()
            .map_err(|_| RepositoryError::Unavailable)?;
        let metadata = path.metadata().map_err(|_| RepositoryError::Unavailable)?;
        // SQLite WAL and our writer lock must use one physical namespace.
        if !is_regular_physical(&metadata) {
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
