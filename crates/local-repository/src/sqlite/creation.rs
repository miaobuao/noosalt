use std::fmt;
use std::fs::{File, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use protocol_types::LocalStoreId;
use replica_kernel::repository::RepositoryError;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use super::{
    APPLICATION_ID, DirectoryHandle, FileIdentity, RepositoryAccess, SqliteRepository, check_file,
    map_error, recover_connection, same_file, suffixed,
};

/// Owns the physical writer before platform protection and across format
/// creation failures. Dropping releases ownership, never deletes local data.
#[must_use = "retain through platform protection and repository creation"]
pub struct SqliteCreateReservation {
    pub(super) access: RepositoryAccess,
    state: CreationState,
    sequence: u64,
    #[cfg(all(test, target_os = "linux"))]
    fault: std::cell::Cell<Option<(tests::Boundary, bool)>>,
}

enum CreationState {
    Vacant,
    Prepared { path: PathBuf, file: File },
    Published(File),
    Rejected(RepositoryError),
}

/// Retains the original writer, installation observations and prepared format.
#[must_use = "recover the reservation or explicitly discard its ownership"]
pub struct SqliteCreateFailure {
    error: RepositoryError,
    reservation: SqliteCreateReservation,
}

impl SqliteCreateFailure {
    pub fn error(&self) -> RepositoryError {
        self.error
    }

    pub fn into_reservation(self) -> SqliteCreateReservation {
        self.reservation
    }

    /// Discard process-local ownership, without removing any files.
    pub fn into_error(self) -> RepositoryError {
        self.error
    }
}

impl fmt::Debug for SqliteCreateFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteCreateFailure")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl SqliteCreateReservation {
    pub(super) fn new(access: RepositoryAccess) -> Self {
        Self {
            access,
            state: CreationState::Vacant,
            sequence: 0,
            #[cfg(all(test, target_os = "linux"))]
            fault: std::cell::Cell::new(None),
        }
    }

    /// None is not proof that an installation never existed.
    pub fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        self.access.installation.read(&self.access.directory)
    }

    /// Bind before platform provisioning, without claiming initialization.
    pub fn bind_installation(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        check_vacant(&self.access.path)?;
        self.access.installation.bind(store, &self.access.directory)
    }

    /// One-shot convenience. On error, discard process-local ownership.
    pub fn create(self) -> Result<SqliteRepository, RepositoryError> {
        self.finish().map_err(|failure| failure.into_error())
    }

    /// Publish only a complete Schema-1 database. An error retains this exact
    /// physical writer; retry never formats or replaces a published database.
    pub fn finish(mut self) -> Result<SqliteRepository, Box<SqliteCreateFailure>> {
        let result = self.finish_connection();
        match result {
            Ok((connection, file_id)) => {
                let CreationState::Published(file) = self.state else {
                    unreachable!()
                };
                let mut repository =
                    SqliteRepository::from_connection(connection, self.access, file, file_id);
                repository.recovery_required = false;
                Ok(repository)
            }
            Err(error) => {
                if matches!(error, RepositoryError::Conflict | RepositoryError::Corrupt) {
                    self.state = CreationState::Rejected(error);
                }
                Err(Box::new(SqliteCreateFailure {
                    error,
                    reservation: self,
                }))
            }
        }
    }

    fn finish_connection(&mut self) -> Result<(Connection, FileIdentity), RepositoryError> {
        if let CreationState::Rejected(error) = self.state {
            return Err(error);
        }
        self.access.installation.check(&self.access.directory)?;
        self.access.bootstrap.check(&self.access.directory)?;
        if matches!(self.state, CreationState::Vacant) {
            self.prepare()?;
        }
        self.publish()?;
        let connection = SqliteRepository::open_connection(&self.access.path)?;
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::Connected)?;
        recover_connection(&connection, &self.access.directory)?;
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::Recovered)?;
        let CreationState::Published(file) = &self.state else {
            unreachable!()
        };
        let file_id = FileIdentity::from_file(file)?;
        Ok((connection, file_id))
    }

    fn prepare(&mut self) -> Result<(), RepositoryError> {
        check_vacant(&self.access.path)?;
        let (path, file) = self.stage()?;
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::StageCreated)?;
        let mut connection = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(map_error)?;
        connection.busy_timeout(Duration::ZERO).map_err(map_error)?;
        // No WAL name may follow the database into its final namespace. Close
        // a full rollback-journal transaction before syncing and renaming.
        connection
            .execute_batch(
                "PRAGMA journal_mode=DELETE;
                 PRAGMA auto_vacuum=INCREMENTAL;
                 PRAGMA synchronous=FULL;
                 PRAGMA fullfsync=ON;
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
        if mode != "delete" || synchronous != 2 {
            return Err(RepositoryError::Unavailable);
        }
        let transaction = connection
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_error)?;
        transaction
            .execute_batch(
                "CREATE TABLE records (
                     key BLOB PRIMARY KEY NOT NULL CHECK(length(key) = 32),
                     revision BLOB NOT NULL CHECK(length(revision) = 8),
                     value BLOB NOT NULL
                 ) STRICT;
                 PRAGMA user_version=1;",
            )
            .map_err(map_error)?;
        transaction
            .pragma_update(None, "application_id", APPLICATION_ID)
            .map_err(map_error)?;
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::SchemaPrepared)?;
        transaction
            .commit()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        connection.close().map_err(|(_, error)| map_error(error))?;
        self.state = CreationState::Prepared { path, file };
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::Formatted)?;
        Ok(())
    }

    fn publish(&mut self) -> Result<(), RepositoryError> {
        if let CreationState::Prepared { path, file } = &self.state {
            match self.access.path.symlink_metadata() {
                Ok(metadata) => {
                    // A failed rename can have an uncertain outcome. Accept
                    // only this exact inode, never another valid empty format.
                    if !same_file(file, &metadata)? {
                        return Err(RepositoryError::Conflict);
                    }
                    match path.symlink_metadata() {
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                        _ => return Err(RepositoryError::Corrupt),
                    }
                    check_sidecars(&self.access.path)?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    check_file(file, path)?;
                    check_sidecars(&self.access.path)?;
                    file.sync_all()
                        .map_err(|_| RepositoryError::OutcomeUnknown)?;
                    #[cfg(all(test, target_os = "linux"))]
                    self.inject(tests::Boundary::FileSynced)?;
                    rename_noreplace(&self.access.directory, path, &self.access.path)?;
                }
                Err(_) => return Err(RepositoryError::Unavailable),
            }
            let CreationState::Prepared { file, .. } =
                std::mem::replace(&mut self.state, CreationState::Vacant)
            else {
                unreachable!()
            };
            self.state = CreationState::Published(file);
            #[cfg(all(test, target_os = "linux"))]
            self.inject(tests::Boundary::Renamed)?;
        }
        let CreationState::Published(file) = &self.state else {
            unreachable!()
        };
        check_file(file, &self.access.path)?;
        file.sync_all()
            .and_then(|()| self.access.directory.sync_all())
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(all(test, target_os = "linux"))]
        self.inject(tests::Boundary::DirectorySynced)?;
        Ok(())
    }

    fn stage(&mut self) -> Result<(PathBuf, File), RepositoryError> {
        loop {
            let sequence = self.sequence;
            self.sequence = sequence
                .checked_add(1)
                .ok_or(RepositoryError::CounterExhausted)?;
            let path = suffixed(
                &self.access.path,
                &format!(".format.pending.{sequence:016x}"),
            );
            // SQLite sidecars of an unknown partial stage are evidence too.
            match check_sidecars(&path) {
                Ok(()) => {}
                Err(RepositoryError::Conflict) => continue,
                Err(error) => return Err(error),
            }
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
}

pub(super) fn check_vacant(path: &Path) -> Result<(), RepositoryError> {
    check_absent(path)?;
    check_sidecars(path)
}

fn check_sidecars(path: &Path) -> Result<(), RepositoryError> {
    for suffix in ["-wal", "-shm", "-journal"] {
        check_absent(&suffixed(path, suffix))?;
    }
    Ok(())
}

fn check_absent(path: &Path) -> Result<(), RepositoryError> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(RepositoryError::Conflict),
        Err(_) => Err(RepositoryError::Unavailable),
    }
}

fn rename_noreplace(
    directory: &DirectoryHandle,
    from: &Path,
    to: &Path,
) -> Result<(), RepositoryError> {
    #[cfg(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "redox"
    ))]
    {
        rustix::fs::renameat_with(
            directory,
            from.file_name().ok_or(RepositoryError::Unavailable)?,
            directory,
            to.file_name().ok_or(RepositoryError::Unavailable)?,
            rustix::fs::RenameFlags::NOREPLACE,
        )
        .map_err(|error| {
            if error == rustix::io::Errno::EXIST {
                RepositoryError::Conflict
            } else {
                RepositoryError::OutcomeUnknown
            }
        })
    }
    #[cfg(not(any(
        target_vendor = "apple",
        target_os = "linux",
        target_os = "android",
        target_os = "redox"
    )))]
    {
        let _ = directory;
        match to.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::fs::rename(from, to).map_err(|_| RepositoryError::OutcomeUnknown)
            }
            Ok(_) => Err(RepositoryError::Conflict),
            Err(_) => Err(RepositoryError::Unavailable),
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
