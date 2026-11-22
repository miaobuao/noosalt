use std::fmt;

use protocol_crypto::{EntropySource, LocalStoreKey, seal_local_record};
use protocol_types::codec::WireValue;
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::{LocalRecordId, LocalStoreId};
use replica_kernel::repository::{RecordWrite, Repository, RepositoryError, RepositoryTransaction};

use super::{EncryptedStore, STORE_CHECK, store_check};
use crate::journal::{FRONTIER_LOCATOR, SessionFrontier};
use crate::{IntentError, ResourceSession};

mod plan;
pub use plan::SessionCreationPlan;

type InitialRecord = (LocalRecordId, LocalRecordPurpose, Vec<u8>);

/// Initial installation ownership, not an unlocked session or save receipt.
/// No service is available until finish verifies the original empty frontier.
/// Drop closes the writer and drops K_store; it never deletes durable records.
/// This process-local state is not a persisted installation identity or journal.
///
/// ```compile_fail
/// use replica_kernel::repository::Repository;
/// use peer_workflows::SessionCreation;
/// fn copy<R: Repository>(pending: &SessionCreation<R>) -> SessionCreation<R> {
///     pending.clone()
/// }
/// ```
#[must_use = "finish creation, retain its failure for retry, or explicitly drop it"]
pub struct SessionCreation<R: Repository> {
    store: EncryptedStore<R>,
    transaction: RepositoryTransaction,
    state: CreationState,
}

enum CreationState {
    Preparing,
    Uncertain(RepositoryError),
    Committed,
    Rejected(IntentError),
}

/// Failure retains the original writer, K_store, prepared ciphertext and known
/// observations. Debug exposes only the typed error, never retained material.
pub struct SessionCreationFailure<R: Repository> {
    creation: SessionCreation<R>,
    error: IntentError,
}

impl<R: Repository> SessionCreationFailure<R> {
    pub fn error(&self) -> &IntentError {
        &self.error
    }

    pub fn into_creation(self) -> SessionCreation<R> {
        self.creation
    }

    /// One-shot callers explicitly discard pending process state, not records.
    pub fn into_error(self) -> IntentError {
        self.error
    }
}

impl<R: Repository> fmt::Debug for SessionCreationFailure<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionCreationFailure")
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl<R: Repository> SessionCreation<R> {
    pub(crate) fn new(repository: R, store: LocalStoreId, key: LocalStoreKey) -> Self {
        Self {
            store: EncryptedStore::open(repository, store, key),
            transaction: RepositoryTransaction {
                require_empty: true,
                writes: Vec::new(),
            },
            state: CreationState::Preparing,
        }
    }

    pub fn store_id(&self) -> LocalStoreId {
        self.store.store_id()
    }

    pub fn finish(
        mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<ResourceSession<R>, Box<SessionCreationFailure<R>>> {
        if let Err(error) = self.initialize(entropy) {
            return Err(Box::new(SessionCreationFailure {
                creation: self,
                error,
            }));
        }
        let Self {
            store,
            transaction,
            state,
        } = self;
        ResourceSession::restore_retaining_store(store, entropy).map_err(|failure| {
            let (store, error) = *failure;
            Box::new(SessionCreationFailure {
                creation: Self {
                    store,
                    transaction,
                    state,
                },
                error,
            })
        })
    }

    fn initialize(&mut self, entropy: &mut impl EntropySource) -> Result<(), IntentError> {
        if let CreationState::Rejected(error) = &self.state {
            return Err(error.clone());
        }
        self.prepare_transaction(entropy)?;
        if !matches!(self.state, CreationState::Preparing) {
            self.reconcile()?;
        }
        if !matches!(self.state, CreationState::Committed) {
            if let Err(error) = self.store.repository.commit(&self.transaction) {
                self.state = CreationState::Uncertain(error);
                return Err(error.into());
            }
            self.state = CreationState::Committed;
            for write in &self.transaction.writes {
                self.store.remember(
                    write.key,
                    RecordRevision::FIRST,
                    EncryptedStore::<R>::fingerprint(&write.value),
                    true,
                )?;
            }
        }
        Ok(())
    }

    fn initial_records(&self) -> Result<[InitialRecord; 2], IntentError> {
        let frontier = self.store.key.record_id(
            self.store.store,
            LocalRecordPurpose::SessionFrontier,
            FRONTIER_LOCATOR,
        );
        if frontier == STORE_CHECK {
            return Err(IntentError::InvalidStore);
        }
        Ok([
            (
                STORE_CHECK,
                LocalRecordPurpose::StoreCheck,
                store_check(self.store.store),
            ),
            (
                frontier,
                LocalRecordPurpose::SessionFrontier,
                SessionFrontier::default().to_canonical_bytes(),
            ),
        ])
    }

    fn prepare_transaction(&mut self, entropy: &mut impl EntropySource) -> Result<(), IntentError> {
        for (key, purpose, plaintext) in self
            .initial_records()?
            .into_iter()
            .skip(self.transaction.writes.len())
        {
            self.prepare(key, purpose, &plaintext, entropy)?;
        }
        Ok(())
    }

    fn prepare(
        &mut self,
        key: protocol_types::LocalRecordId,
        purpose: LocalRecordPurpose,
        plaintext: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        let value = seal_local_record(
            &self.store.key,
            EncryptedStore::<R>::binding(self.store.store, key, RecordRevision::FIRST, purpose),
            plaintext,
            entropy,
        )?;
        self.transaction.writes.push(RecordWrite {
            key,
            expected: None,
            value,
            prunable: false,
        });
        Ok(())
    }

    fn reconcile(&mut self) -> Result<(), IntentError> {
        self.store.recovery_required.set(true);
        self.store.repository.recover()?;
        let mut present = 0;
        for write in &self.transaction.writes {
            match self.store.repository.read(write.key)? {
                Some(record) => {
                    if record.revision != RecordRevision::FIRST || record.value != write.value {
                        return self.reject(IntentError::InvalidStore);
                    }
                    self.store.remember(
                        write.key,
                        record.revision,
                        EncryptedStore::<R>::fingerprint(&record.value),
                        true,
                    )?;
                    present += 1;
                }
                None if self.store.observed.borrow().contains_key(&write.key) => {
                    return self.reject(RepositoryError::Corrupt.into());
                }
                None => {}
            }
        }
        if present == self.transaction.writes.len() {
            self.state = CreationState::Committed;
            Ok(())
        } else if present == 0
            && matches!(
                self.state,
                CreationState::Uncertain(
                    RepositoryError::Busy
                        | RepositoryError::Unavailable
                        | RepositoryError::OutcomeUnknown
                )
            )
        {
            self.state = CreationState::Preparing;
            Ok(())
        } else {
            let error = match self.state {
                CreationState::Uncertain(error) if present == 0 => error.into(),
                _ => IntentError::InvalidStore,
            };
            self.reject(error)
        }
    }

    fn reject(&mut self, error: IntentError) -> Result<(), IntentError> {
        // A later empty image cannot erase an already observed contradiction.
        self.state = CreationState::Rejected(error.clone());
        Err(error)
    }
}
