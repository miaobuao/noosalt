use std::fmt;
use std::fs::File;

use protocol_types::LocalStoreId;
use replica_kernel::repository::RepositoryError;
use rusqlite::Connection;

use super::{FileIdentity, RepositoryAccess, SqliteRepository, check_file, recover_connection};

/// Holds the physical writer and original file before platform unsealing or
/// SQLite recovery. No key, schema initialization or session authority lives here.
#[must_use = "retain through installation discovery and database opening"]
pub struct SqliteOpenReservation {
    pub(super) access: RepositoryAccess,
    file: File,
    rejected: Option<RepositoryError>,
}

/// Retains the original writer, file identity and installation observations.
#[must_use = "recover the reservation or explicitly discard its ownership"]
pub struct SqliteOpenFailure {
    error: RepositoryError,
    reservation: SqliteOpenReservation,
}

impl SqliteOpenFailure {
    pub fn error(&self) -> RepositoryError {
        self.error
    }

    pub fn into_reservation(self) -> SqliteOpenReservation {
        self.reservation
    }

    /// Discard process-local ownership, never delete or initialize files.
    pub fn into_error(self) -> RepositoryError {
        self.error
    }
}

impl fmt::Debug for SqliteOpenFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteOpenFailure")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl SqliteOpenReservation {
    pub(super) fn new(access: RepositoryAccess) -> Result<Self, RepositoryError> {
        let file = access.database_file()?;
        Ok(Self {
            access,
            file,
            rejected: None,
        })
    }

    /// Read under the writer before unsealing. None is an unknown binding,
    /// never permission to generate a replacement key for this existing file.
    pub fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        let result = self
            .check_file()
            .and_then(|()| self.access.installation.read(&self.access.directory));
        self.remember_error(&result);
        result
    }

    pub fn finish(mut self) -> Result<SqliteRepository, Box<SqliteOpenFailure>> {
        let result = self.finish_connection();
        self.remember_error(&result);
        match result {
            Ok((connection, file_id)) => {
                let mut repository =
                    SqliteRepository::from_connection(connection, self.access, self.file, file_id);
                repository.recovery_required = false;
                Ok(repository)
            }
            Err(error) => Err(Box::new(SqliteOpenFailure {
                error,
                reservation: self,
            })),
        }
    }

    fn finish_connection(&mut self) -> Result<(Connection, FileIdentity), RepositoryError> {
        self.check_file()?;
        self.access.installation.check(&self.access.directory)?;
        self.access.bootstrap.check(&self.access.directory)?;
        let connection = SqliteRepository::open_connection(&self.access.path)?;
        recover_connection(&connection, &self.access.directory)?;
        self.check_file()?;
        let file_id = FileIdentity::from_file(&self.file)?;
        Ok((connection, file_id))
    }

    fn check_file(&self) -> Result<(), RepositoryError> {
        if let Some(error) = self.rejected {
            return Err(error);
        }
        check_file(&self.file, &self.access.path)
    }

    fn remember_error<T>(&mut self, result: &Result<T, RepositoryError>) {
        if let Err(error @ (RepositoryError::Corrupt | RepositoryError::Conflict)) = result {
            self.rejected = Some(*error);
        }
    }
}
