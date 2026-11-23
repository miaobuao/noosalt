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
use protocol_types::{LocalRecordId, LocalStoreId, ObjectId};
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
const PRUNABLE_ROWID_BASE: i64 = -(1_i64 << 62);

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
    file_id: FileIdentity,
    #[cfg(unix)]
    wal_path: PathBuf,
    #[cfg(unix)]
    synced_wal_id: Option<(u64, u64)>,
    #[cfg(all(test, unix))]
    dir_syncs: usize,
    directory: DirectoryHandle,
    _writer: WriterLock,
    installation: InstallationMetadata,
    bootstrap: BootstrapMetadata,
    recovery_required: bool,
    rejected: bool,
}

#[derive(Clone, Copy)]
pub(super) struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileIdentity {
    pub(super) fn from_file(file: &File) -> Result<Self, RepositoryError> {
        let metadata = file.metadata().map_err(|_| RepositoryError::Unavailable)?;
        if !metadata.is_file() {
            return Err(RepositoryError::Corrupt);
        }
        Ok(Self {
            #[cfg(unix)]
            dev: metadata.dev(),
            #[cfg(unix)]
            ino: metadata.ino(),
        })
    }

    fn matches(&self, file: &File, metadata: &std::fs::Metadata) -> Result<bool, RepositoryError> {
        #[cfg(unix)]
        {
            let _ = file;
            Ok(metadata.is_file()
                && metadata.nlink() == 1
                && self.dev == metadata.dev()
                && self.ino == metadata.ino())
        }
        #[cfg(not(unix))]
        {
            same_file(file, metadata)
        }
    }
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

    fn from_connection(
        connection: Connection,
        access: RepositoryAccess,
        file: File,
        file_id: FileIdentity,
    ) -> Self {
        let RepositoryAccess {
            directory,
            writer,
            installation,
            bootstrap,
            path,
        } = access;
        #[cfg(unix)]
        let wal_path = suffixed(&path, "-wal");
        Self {
            connection,
            path,
            file,
            file_id,
            #[cfg(unix)]
            wal_path,
            #[cfg(unix)]
            synced_wal_id: None,
            #[cfg(all(test, unix))]
            dir_syncs: 0,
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
                 PRAGMA cache_size=-8192;",
            )
            .map_err(map_error)?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "mmap_size is an optional performance hint unsupported on some platforms/filesystems"
        )]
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
        #[cfg(unix)]
        {
            self.synced_wal_id = None;
        }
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

    fn read_fingerprints(
        &self,
        keys: &[LocalRecordId],
    ) -> Result<Vec<Option<(RecordRevision, ObjectId)>>, RepositoryError> {
        if self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        struct TxGuard<'a> {
            conn: &'a Connection,
            active: bool,
        }
        impl Drop for TxGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "Drop cannot propagate errors while rolling back an aborted SQLite transaction"
                    )]
                    let _ = self.conn.execute_batch("ROLLBACK");
                }
            }
        }
        self.connection
            .execute_batch("BEGIN DEFERRED")
            .map_err(map_error)?;
        let mut guard = TxGuard {
            conn: &self.connection,
            active: true,
        };
        let mut stmt = self
            .connection
            .prepare("SELECT revision, value FROM records WHERE key = ?1")
            .map_err(map_error)?;
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            let mut rows = stmt.query([key.as_bytes().as_slice()]).map_err(map_error)?;
            if let Some(row) = rows.next().map_err(map_error)? {
                let revision = row
                    .get_ref(0)
                    .map_err(map_error)?
                    .as_blob()
                    .map_err(|_| RepositoryError::Corrupt)?;
                let value = row
                    .get_ref(1)
                    .map_err(map_error)?
                    .as_blob()
                    .map_err(|_| RepositoryError::Corrupt)?;
                out.push(Some((
                    decode_revision(revision)?,
                    ObjectId::for_stored_object(value),
                )));
            } else {
                out.push(None);
            }
        }
        drop(stmt);
        self.connection.execute_batch("COMMIT").map_err(map_error)?;
        guard.active = false;
        Ok(out)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        if self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let result = self.write(transaction);
        if result.is_err() {
            #[cfg(unix)]
            {
                self.synced_wal_id = None;
            }
        }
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

    fn prune_obsolete(&mut self, keys: &[LocalRecordId]) -> Result<(), RepositoryError> {
        if self.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        if keys.is_empty() {
            return Ok(());
        }
        let result = self.prune_keys(keys);
        if result.is_err() {
            #[cfg(unix)]
            {
                self.synced_wal_id = None;
            }
        }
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
        let mut next_durable_rowid = if transaction
            .writes
            .iter()
            .any(|write| write.expected.is_none() && !write.prunable)
        {
            let max_rowid: i64 = pending
                .query_row(
                    "SELECT COALESCE(MAX(rowid), 0) FROM records WHERE rowid > 0",
                    [],
                    |row| row.get(0),
                )
                .map_err(map_error)?;
            Some(max_rowid)
        } else {
            None
        };
        let mut next_prunable_rowid = if transaction
            .writes
            .iter()
            .any(|write| write.expected.is_none() && write.prunable)
        {
            let max_rowid: i64 = pending
                .query_row(
                    "SELECT COALESCE(MAX(rowid), ?1) FROM records WHERE rowid < 0",
                    [PRUNABLE_ROWID_BASE],
                    |row| row.get(0),
                )
                .map_err(map_error)?;
            Some(max_rowid)
        } else {
            None
        };
        {
            let mut insert = pending
                .prepare(
                    "INSERT INTO records (rowid, key, revision, value) VALUES (?1, ?2, ?3, ?4)",
                )
                .map_err(map_error)?;
            let mut update = pending
                .prepare("UPDATE records SET revision = ?2, value = ?3 WHERE key = ?1")
                .map_err(map_error)?;
            for write in &transaction.writes {
                let revision_bytes = write.revision()?.get().to_be_bytes();
                let value_bytes = write.value.to_canonical_bytes();
                if write.expected.is_none() {
                    let rowid = if write.prunable {
                        let next = next_prunable_rowid
                            .as_mut()
                            .ok_or(RepositoryError::Unavailable)?;
                        *next = next
                            .checked_add(1)
                            .filter(|&r| r < 0)
                            .ok_or(RepositoryError::CounterExhausted)?;
                        *next
                    } else {
                        let next = next_durable_rowid
                            .as_mut()
                            .ok_or(RepositoryError::Unavailable)?;
                        *next = next
                            .checked_add(1)
                            .ok_or(RepositoryError::CounterExhausted)?;
                        *next
                    };
                    insert
                        .execute(params![
                            rowid,
                            write.key.as_bytes().as_slice(),
                            revision_bytes.as_slice(),
                            value_bytes,
                        ])
                        .map_err(map_error)?;
                } else {
                    let updated = update
                        .execute(params![
                            write.key.as_bytes().as_slice(),
                            revision_bytes.as_slice(),
                            value_bytes,
                        ])
                        .map_err(map_error)?;
                    if updated != 1 {
                        return Err(RepositoryError::Corrupt);
                    }
                }
            }
        }
        pending
            .commit()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        self.sync_wal_directory()?;
        self.check_physical_file()
    }

    fn prune_keys(&mut self, keys: &[LocalRecordId]) -> Result<(), RepositoryError> {
        self.check_physical_file()?;
        let pending = self
            .connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_error)?;
        {
            let mut delete = pending
                .prepare("DELETE FROM records WHERE key = ?1")
                .map_err(map_error)?;
            for key in keys {
                delete
                    .execute([key.as_bytes().as_slice()])
                    .map_err(map_error)?;
            }
        }
        pending
            .commit()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        if let Ok(mut stmt) = self.connection.prepare("PRAGMA incremental_vacuum")
            && let Ok(mut rows) = stmt.query([])
        {
            while matches!(rows.next(), Ok(Some(_))) {}
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "WAL checkpoint truncation is best-effort compaction after commit; concurrent readers may keep WAL busy"
        )]
        let _ = self
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                row.get::<_, u32>(0)
            });
        #[cfg(unix)]
        {
            self.synced_wal_id = None;
        }
        self.sync_wal_directory()?;
        self.check_physical_file()
    }

    fn sync_wal_directory(&mut self) -> Result<(), RepositoryError> {
        // A newly created/recreated WAL name must be durable before a workflow
        // can acknowledge its commit, even when SQLite has synced its contents.
        #[cfg(unix)]
        {
            match self.wal_path.symlink_metadata() {
                Ok(meta) if meta.is_file() => {
                    let wal_id = (meta.dev(), meta.ino());
                    if self.synced_wal_id == Some(wal_id) {
                        return Ok(());
                    }
                    self.directory
                        .sync_all()
                        .map_err(|_| RepositoryError::OutcomeUnknown)?;
                    #[cfg(test)]
                    {
                        self.dir_syncs += 1;
                    }
                    self.synced_wal_id = Some(wal_id);
                    Ok(())
                }
                Ok(_) | Err(_) => {
                    self.synced_wal_id = None;
                    self.directory
                        .sync_all()
                        .map_err(|_| RepositoryError::OutcomeUnknown)?;
                    #[cfg(test)]
                    {
                        self.dir_syncs += 1;
                    }
                    Ok(())
                }
            }
        }
        #[cfg(not(unix))]
        {
            self.directory
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)
        }
    }

    fn check_physical_file(&mut self) -> Result<(), RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        let result = check_file_identity(&self.file_id, &self.file, &self.path);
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

fn check_file_identity(
    file_id: &FileIdentity,
    file: &File,
    path: &Path,
) -> Result<(), RepositoryError> {
    let metadata = path
        .symlink_metadata()
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => RepositoryError::Corrupt,
            _ => RepositoryError::Unavailable,
        })?;
    if file_id.matches(file, &metadata)? {
        Ok(())
    } else {
        Err(RepositoryError::Corrupt)
    }
}

pub(super) fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut path = path.as_os_str().to_os_string();
    path.push(suffix);
    path.into()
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

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::{MetadataExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use protocol_types::LocalRecordId;
    use protocol_types::cipher::ObjectNonce;
    use protocol_types::local::{EncryptedLocalRecordV1, RecordRevision};
    use replica_kernel::repository::{
        RecordWrite, Repository, RepositoryError, RepositoryTransaction,
    };

    use super::*;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            loop {
                let path = std::env::temp_dir().join(format!(
                    "noosalt-sqlite-unit-{}-{}",
                    std::process::id(),
                    NEXT.fetch_add(1, Ordering::Relaxed)
                ));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path.join("repository.sqlite")),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("{error}"),
                }
            }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            std::fs::remove_dir_all(self.0.parent().unwrap()).unwrap();
        }
    }

    fn record(byte: u8) -> EncryptedLocalRecordV1 {
        EncryptedLocalRecordV1 {
            nonce: ObjectNonce::from_bytes([byte; 24]),
            ciphertext: vec![byte; 16],
        }
    }

    fn write_tx(byte: u8, expected: Option<RecordRevision>) -> RepositoryTransaction {
        RepositoryTransaction {
            require_empty: false,
            writes: vec![RecordWrite {
                key: LocalRecordId::from_bytes([0x11; 32]),
                expected,
                value: record(byte),
                prunable: false,
            }],
        }
    }

    #[test]
    fn consecutive_commits_reuse_wal_inode_cache_and_persist_across_reopen() {
        let scratch = Scratch::new();
        let mut repository = SqliteRepository::create(&scratch.0).unwrap();
        assert_eq!(repository.synced_wal_id, None);
        assert_eq!(repository.dir_syncs, 0);

        repository.commit(&write_tx(1, None)).unwrap();
        assert_eq!(repository.dir_syncs, 1);
        let wal_meta = repository.wal_path.symlink_metadata().unwrap();
        assert_eq!(
            repository.synced_wal_id,
            Some((wal_meta.dev(), wal_meta.ino()))
        );

        let rev1 = RecordRevision::FIRST;
        let rev2 = rev1.next().unwrap();
        repository.commit(&write_tx(2, Some(rev1))).unwrap();
        assert_eq!(repository.dir_syncs, 1);

        repository.commit(&write_tx(3, Some(rev2))).unwrap();
        assert_eq!(repository.dir_syncs, 1);

        drop(repository);

        let reopened = SqliteRepository::open(&scratch.0).unwrap();
        let stored = reopened
            .read(LocalRecordId::from_bytes([0x11; 32]))
            .unwrap()
            .unwrap();
        assert_eq!(stored.revision, rev2.next().unwrap());
        assert_eq!(stored.value, record(3));
    }

    #[test]
    fn wal_invalidation_recover_and_commit_errors_trigger_fresh_directory_sync() {
        let scratch = Scratch::new();
        let mut repository = SqliteRepository::create(&scratch.0).unwrap();

        let mut rev = None;
        repository.commit(&write_tx(1, rev)).unwrap();
        rev = Some(RecordRevision::FIRST);
        assert_eq!(repository.dir_syncs, 1);
        assert!(repository.synced_wal_id.is_some());

        // recover() clears cached WAL identity so the next commit syncs again.
        repository.recover().unwrap();
        assert_eq!(repository.synced_wal_id, None);
        repository.commit(&write_tx(2, rev)).unwrap();
        rev = Some(rev.unwrap().next().unwrap());
        assert_eq!(repository.dir_syncs, 2);
        assert!(repository.synced_wal_id.is_some());

        // Any commit error clears cached WAL identity.
        assert_eq!(
            repository.commit(&write_tx(99, None)),
            Err(RepositoryError::Conflict)
        );
        assert_eq!(repository.synced_wal_id, None);
        repository.commit(&write_tx(3, rev)).unwrap();
        rev = Some(rev.unwrap().next().unwrap());
        assert_eq!(repository.dir_syncs, 3);
        let original_wal = repository.synced_wal_id.unwrap();

        // Replacing -wal with a new inode misses the cache and syncs the directory.
        let wal_copy = scratch.0.with_file_name("wal-copy");
        std::fs::copy(&repository.wal_path, &wal_copy).unwrap();
        std::fs::rename(&wal_copy, &repository.wal_path).unwrap();
        let replaced_meta = repository.wal_path.symlink_metadata().unwrap();
        assert_ne!((replaced_meta.dev(), replaced_meta.ino()), original_wal);
        repository.commit(&write_tx(4, rev)).unwrap();
        rev = Some(rev.unwrap().next().unwrap());
        assert_eq!(repository.dir_syncs, 4);
        assert_eq!(
            repository.synced_wal_id,
            Some((replaced_meta.dev(), replaced_meta.ino()))
        );

        // Removing -wal clears cache and forces directory sync.
        std::fs::remove_file(&repository.wal_path).unwrap();
        repository.commit(&write_tx(5, rev)).unwrap();
        rev = Some(rev.unwrap().next().unwrap());
        assert_eq!(repository.dir_syncs, 5);
        assert_eq!(repository.synced_wal_id, None);

        // A symlink at -wal is never cached and forces directory sync.
        let external = scratch.0.with_file_name("external-wal");
        std::fs::write(&external, b"").unwrap();
        symlink(&external, &repository.wal_path).unwrap();
        repository.commit(&write_tx(6, rev)).unwrap();
        assert_eq!(repository.dir_syncs, 6);
        assert_eq!(repository.synced_wal_id, None);
    }

    #[test]
    fn cached_physical_file_identity_catches_unlink_replacement_hard_link_and_symlink() {
        for tamper in 0..4 {
            let scratch = Scratch::new();
            let mut repository = SqliteRepository::create(&scratch.0).unwrap();
            repository.commit(&write_tx(1, None)).unwrap();
            let other = scratch.0.with_file_name("other.sqlite");
            match tamper {
                0 => std::fs::remove_file(&scratch.0).unwrap(),
                1 => {
                    drop(SqliteRepository::create(&other).unwrap());
                    std::fs::rename(&other, &scratch.0).unwrap();
                }
                2 => std::fs::hard_link(&scratch.0, &other).unwrap(),
                _ => {
                    std::fs::rename(&scratch.0, &other).unwrap();
                    symlink(&other, &scratch.0).unwrap();
                }
            }
            assert_eq!(
                repository.commit(&write_tx(2, Some(RecordRevision::FIRST))),
                Err(RepositoryError::Corrupt),
                "tamper={tamper}"
            );
            assert!(repository.rejected);
            assert_eq!(
                repository.recover(),
                Err(RepositoryError::Corrupt),
                "tamper={tamper}"
            );
        }
    }

    #[test]
    fn read_fingerprints_matches_read_revisions_and_requires_recovery() {
        let scratch = Scratch::new();
        let mut repository = SqliteRepository::create(&scratch.0).unwrap();
        let k1 = LocalRecordId::from_bytes([0x21; 32]);
        let k2 = LocalRecordId::from_bytes([0x22; 32]);
        let missing = LocalRecordId::from_bytes([0x23; 32]);

        let tx = RepositoryTransaction {
            require_empty: false,
            writes: vec![
                RecordWrite {
                    key: k1,
                    expected: None,
                    value: record(11),
                    prunable: false,
                },
                RecordWrite {
                    key: k2,
                    expected: None,
                    value: record(22),
                    prunable: false,
                },
            ],
        };
        repository.commit(&tx).unwrap();
        repository
            .commit(&RepositoryTransaction {
                require_empty: false,
                writes: vec![RecordWrite {
                    key: k2,
                    expected: Some(RecordRevision::FIRST),
                    value: record(23),
                    prunable: false,
                }],
            })
            .unwrap();

        assert_eq!(repository.read_fingerprints(&[]), Ok(Vec::new()));

        let fps = repository.read_fingerprints(&[k1, missing, k2]).unwrap();
        let expected: Vec<Option<(RecordRevision, ObjectId)>> = [k1, missing, k2]
            .into_iter()
            .map(|k| {
                repository.read(k).unwrap().map(|stored| {
                    (
                        stored.revision,
                        ObjectId::for_stored_object(&stored.value.to_canonical_bytes()),
                    )
                })
            })
            .collect();
        assert_eq!(fps, expected);

        repository.recovery_required = true;
        assert_eq!(
            repository.read_fingerprints(&[k1]),
            Err(RepositoryError::OutcomeUnknown)
        );
        assert_eq!(
            repository.prune_obsolete(&[k1]),
            Err(RepositoryError::OutcomeUnknown)
        );
    }

    #[test]
    fn prune_obsolete_deletes_records_reclaims_space_and_persists_across_reopen() {
        let scratch = Scratch::new();
        let mut repository = SqliteRepository::create(&scratch.0).unwrap();

        let make_key = |tag: u8, idx: u16| {
            let mut bytes = [0_u8; 32];
            bytes[..2].copy_from_slice(&idx.to_le_bytes());
            bytes[31] = tag;
            LocalRecordId::from_bytes(bytes)
        };
        let prunable_keys: Vec<LocalRecordId> = (0..200_u16).map(|i| make_key(0x10, i)).collect();
        let durable_keys: Vec<LocalRecordId> = (0..200_u16).map(|i| make_key(0x20, i)).collect();
        let large_key = LocalRecordId::from_bytes([0x99; 32]);

        repository
            .commit(&RepositoryTransaction {
                require_empty: false,
                writes: vec![RecordWrite {
                    key: large_key,
                    expected: None,
                    value: EncryptedLocalRecordV1 {
                        nonce: ObjectNonce::from_bytes([0x55; 24]),
                        ciphertext: vec![0x5a; 200 * 1024],
                    },
                    prunable: false,
                }],
            })
            .unwrap();

        // Interleave prunable and durable inserts in alternating commits.
        for i in 0..200_u16 {
            repository
                .commit(&RepositoryTransaction {
                    require_empty: false,
                    writes: vec![RecordWrite {
                        key: prunable_keys[usize::from(i)],
                        expected: None,
                        value: EncryptedLocalRecordV1 {
                            nonce: ObjectNonce::from_bytes([i.to_le_bytes()[0]; 24]),
                            ciphertext: vec![i.to_le_bytes()[0].wrapping_add(1); 1536],
                        },
                        prunable: true,
                    }],
                })
                .unwrap();
            repository
                .commit(&RepositoryTransaction {
                    require_empty: false,
                    writes: vec![RecordWrite {
                        key: durable_keys[usize::from(i)],
                        expected: None,
                        value: EncryptedLocalRecordV1 {
                            nonce: ObjectNonce::from_bytes(
                                [i.to_le_bytes()[0].wrapping_add(3); 24],
                            ),
                            ciphertext: vec![i.to_le_bytes()[0].wrapping_add(7); 1536],
                        },
                        prunable: false,
                    }],
                })
                .unwrap();
        }

        // Overwrite the large durable blob so old overflow pages enter the freelist.
        repository
            .commit(&RepositoryTransaction {
                require_empty: false,
                writes: vec![RecordWrite {
                    key: large_key,
                    expected: Some(RecordRevision::FIRST),
                    value: EncryptedLocalRecordV1 {
                        nonce: ObjectNonce::from_bytes([0x66; 24]),
                        ciphertext: vec![0x6b; 240 * 1024],
                    },
                    prunable: false,
                }],
            })
            .unwrap();

        let _ = repository
            .connection
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
                row.get::<_, u32>(0)
            });
        let wal_bytes = std::fs::metadata(suffixed(&scratch.0, "-wal"))
            .map(|m| m.len())
            .unwrap_or(0);
        assert_eq!(wal_bytes, 0);

        let total_disk = |db: &Path| -> u64 {
            let main = std::fs::metadata(db).map(|m| m.len()).unwrap_or(0);
            let wal = std::fs::metadata(suffixed(db, "-wal"))
                .map(|m| m.len())
                .unwrap_or(0);
            main + wal
        };
        let before_bytes = total_disk(&scratch.0);
        assert!(
            repository
                .read_fingerprints(&prunable_keys)
                .unwrap()
                .iter()
                .all(Option::is_some)
        );
        let pre_durable_fps = repository.read_fingerprints(&durable_keys).unwrap();
        assert!(pre_durable_fps.iter().all(Option::is_some));
        let pre_large_fp = repository.read_fingerprints(&[large_key]).unwrap();
        assert_eq!(
            repository
                .read(large_key)
                .unwrap()
                .unwrap()
                .value
                .ciphertext
                .len(),
            240 * 1024
        );

        repository.prune_obsolete(&prunable_keys).unwrap();
        let freelist: u32 = repository
            .connection
            .pragma_query_value(None, "freelist_count", |row| row.get(0))
            .unwrap();
        assert_eq!(freelist, 0);
        let after_bytes = total_disk(&scratch.0);
        assert!(
            after_bytes + 200_000 < before_bytes,
            "expected sqlite disk size to shrink by >200 KB after pruning: before={before_bytes} after={after_bytes}"
        );

        assert!(
            repository
                .read_fingerprints(&prunable_keys)
                .unwrap()
                .iter()
                .all(Option::is_none)
        );
        assert_eq!(
            repository.read_fingerprints(&durable_keys).unwrap(),
            pre_durable_fps
        );
        assert_eq!(
            repository.read_fingerprints(&[large_key]).unwrap(),
            pre_large_fp
        );

        drop(repository);
        let reopened = SqliteRepository::open(&scratch.0).unwrap();
        assert!(
            reopened
                .read_fingerprints(&prunable_keys)
                .unwrap()
                .iter()
                .all(Option::is_none)
        );
        assert_eq!(
            reopened.read_fingerprints(&durable_keys).unwrap(),
            pre_durable_fps
        );
        assert_eq!(
            reopened.read_fingerprints(&[large_key]).unwrap(),
            pre_large_fp
        );
        assert_eq!(
            reopened.read(large_key).unwrap().unwrap().value.ciphertext,
            vec![0x6b; 240 * 1024]
        );
    }
}
