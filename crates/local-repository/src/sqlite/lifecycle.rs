use protocol_types::local::RecordRevision;
use protocol_types::{LocalBootstrapPlanId, LocalRecordId, LocalStoreId, ObjectId};
use replica_kernel::repository::{
    BootstrapSnapshot, InstallationDatabaseState, InstallationRepository, Repository,
    RepositoryError, RepositoryTransaction, StoredRecord,
};

use super::*;

/// Lifecycle composition over the original SQLite adapter. Retains its same
/// physical writer across metadata, format/open failures and record recovery.
pub struct SqliteInstallationRepository {
    state: Option<State>,
}

enum State {
    Unformatted(SqliteCreateReservation),
    Existing(SqliteOpenReservation),
    Open(SqliteRepository),
}

impl SqliteInstallation {
    pub fn into_repository(self) -> SqliteInstallationRepository {
        let state = match self {
            Self::Unformatted(reservation) => State::Unformatted(reservation),
            Self::Existing(reservation) => State::Existing(reservation),
        };
        SqliteInstallationRepository { state: Some(state) }
    }
}

impl SqliteInstallationRepository {
    fn metadata(
        &mut self,
    ) -> (
        &mut BootstrapMetadata,
        &mut InstallationMetadata,
        &DirectoryHandle,
    ) {
        match self
            .state
            .as_mut()
            .expect("ownership restored after synchronous transfer")
        {
            State::Unformatted(reservation) => (
                &mut reservation.access.bootstrap,
                &mut reservation.access.installation,
                &reservation.access.directory,
            ),
            State::Existing(reservation) => (
                &mut reservation.access.bootstrap,
                &mut reservation.access.installation,
                &reservation.access.directory,
            ),
            State::Open(repository) => (
                &mut repository.bootstrap,
                &mut repository.installation,
                &repository.directory,
            ),
        }
    }
}

impl InstallationRepository for SqliteInstallationRepository {
    fn database_state(&self) -> InstallationDatabaseState {
        match self
            .state
            .as_ref()
            .expect("ownership restored after synchronous transfer")
        {
            State::Unformatted(_) => InstallationDatabaseState::Absent,
            State::Existing(_) => InstallationDatabaseState::Existing,
            State::Open(_) => InstallationDatabaseState::Open,
        }
    }

    fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        match self
            .state
            .as_mut()
            .expect("ownership restored after synchronous transfer")
        {
            State::Unformatted(reservation) => reservation.installation_id(),
            State::Existing(reservation) => reservation.installation_id(),
            State::Open(repository) => repository.installation_id(),
        }
    }

    fn bind_installation(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        let (bootstrap, _, directory) = self.metadata();
        bootstrap.check(directory)?;
        if bootstrap
            .read_intent(directory)?
            .is_none_or(|intent| intent.store != store)
        {
            return Err(RepositoryError::Conflict);
        }
        if self.database_state() != InstallationDatabaseState::Absent {
            return if self.installation_id()? == Some(store) {
                Ok(())
            } else {
                Err(RepositoryError::Corrupt)
            };
        }
        let State::Unformatted(reservation) = self.state.as_mut().unwrap() else {
            unreachable!()
        };
        reservation.bind_installation(store)
    }

    fn bootstrap_snapshot(
        &mut self,
        expected_plan_length: usize,
    ) -> Result<BootstrapSnapshot, RepositoryError> {
        let (bootstrap, _, directory) = self.metadata();
        bootstrap.snapshot(expected_plan_length, directory)
    }

    fn begin_bootstrap(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        if self.database_state() != InstallationDatabaseState::Absent {
            return Err(RepositoryError::Conflict);
        }
        let (bootstrap, installation, directory) = self.metadata();
        if let Some(existing) = installation.read(directory)?
            && (existing != store
                || bootstrap
                    .read_intent(directory)?
                    .is_none_or(|intent| intent.store != store))
        {
            return Err(RepositoryError::Conflict);
        }
        bootstrap.begin(store, directory)
    }

    fn save_bootstrap_plan(
        &mut self,
        store: LocalStoreId,
        plan: &[u8],
    ) -> Result<(), RepositoryError> {
        let (bootstrap, installation, directory) = self.metadata();
        if installation.read(directory)? != Some(store) {
            return Err(RepositoryError::Corrupt);
        }
        bootstrap.save_plan(store, plan, directory)
    }

    fn complete_bootstrap(
        &mut self,
        store: LocalStoreId,
        plan: LocalBootstrapPlanId,
    ) -> Result<(), RepositoryError> {
        let State::Open(repository) = self.state.as_mut().ok_or(RepositoryError::OutcomeUnknown)?
        else {
            return Err(RepositoryError::OutcomeUnknown);
        };
        repository.check_physical_file()?;
        if repository.installation.read(&repository.directory)? != Some(store) {
            return Err(RepositoryError::Corrupt);
        }
        repository
            .bootstrap
            .complete(store, plan, &repository.directory)
    }

    fn prepare_database(&mut self) -> Result<(), RepositoryError> {
        if self.database_state() == InstallationDatabaseState::Absent {
            let (bootstrap, installation, directory) = self.metadata();
            let store = bootstrap.format_store(directory)?;
            if installation.read(directory)? != Some(store) {
                return Err(RepositoryError::Corrupt);
            }
        }
        let state = self
            .state
            .take()
            .expect("ownership restored after synchronous transfer");
        let (state, result) = match state {
            State::Unformatted(reservation) => match reservation.finish() {
                Ok(repository) => (State::Open(repository), Ok(())),
                Err(failure) => {
                    let error = failure.error();
                    (State::Unformatted(failure.into_reservation()), Err(error))
                }
            },
            State::Existing(reservation) => match reservation.finish() {
                Ok(repository) => (State::Open(repository), Ok(())),
                Err(failure) => {
                    let error = failure.error();
                    (State::Existing(failure.into_reservation()), Err(error))
                }
            },
            state @ State::Open(_) => (state, Ok(())),
        };
        self.state = Some(state);
        result
    }
}

impl Repository for SqliteInstallationRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        match self.state.as_mut().ok_or(RepositoryError::OutcomeUnknown)? {
            State::Unformatted(_) => Err(RepositoryError::OutcomeUnknown),
            State::Existing(_) => self.prepare_database(),
            State::Open(repository) => repository.recover(),
        }
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        match self.state.as_ref().ok_or(RepositoryError::OutcomeUnknown)? {
            State::Open(repository) => repository.read(key),
            _ => Err(RepositoryError::OutcomeUnknown),
        }
    }

    fn read_fingerprints(
        &self,
        keys: &[LocalRecordId],
    ) -> Result<Vec<Option<(RecordRevision, ObjectId)>>, RepositoryError> {
        match self.state.as_ref().ok_or(RepositoryError::OutcomeUnknown)? {
            State::Open(repository) => repository.read_fingerprints(keys),
            _ => Err(RepositoryError::OutcomeUnknown),
        }
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        match self.state.as_mut().ok_or(RepositoryError::OutcomeUnknown)? {
            State::Open(repository) => repository.commit(transaction),
            _ => Err(RepositoryError::OutcomeUnknown),
        }
    }

    fn prune_obsolete(&mut self, keys: &[LocalRecordId]) -> Result<(), RepositoryError> {
        match self.state.as_mut().ok_or(RepositoryError::OutcomeUnknown)? {
            State::Open(repository) => repository.prune_obsolete(keys),
            _ => Err(RepositoryError::OutcomeUnknown),
        }
    }
}
