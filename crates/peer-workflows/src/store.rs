use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use protocol_crypto::{
    AeadOpenedPlaintext, EntropySource, LocalStoreKey, ProtectablePrivateKey, open_local_record,
    seal_local_record,
};
use protocol_types::codec::{Encoder, SchemaVersion, WireValue};
use protocol_types::local::{
    EncryptedLocalRecordV1, LocalPrivateKeyId, LocalRecordBinding, LocalRecordPurpose,
    RecordRevision,
};
use protocol_types::{LocalRecordId, LocalStoreId, ObjectId};
use replica_kernel::repository::{RecordWrite, Repository, RepositoryTransaction, StoredRecord};
use zeroize::Zeroizing;

use crate::IntentError;

mod creation;
pub use creation::{SessionCreation, SessionCreationFailure, SessionCreationPlan};

const STORE_CHECK: LocalRecordId = LocalRecordId::from_bytes([0; 32]);

struct RecordObservation {
    revision: RecordRevision,
    fingerprint: ObjectId,
    committed: bool,
}

/// No K_store or decrypted records. Preserve the writer and observations when
/// dropping an unlocked session; a lock must not reset rollback detection.
pub(crate) struct ClosedStore<R: Repository> {
    repository: R,
    store: LocalStoreId,
    observed: BTreeMap<LocalRecordId, RecordObservation>,
}

impl<R: Repository> ClosedStore<R> {
    pub fn new(repository: R, store: LocalStoreId) -> Self {
        Self {
            repository,
            store,
            observed: BTreeMap::new(),
        }
    }

    pub fn open(self, key: LocalStoreKey) -> EncryptedStore<R> {
        EncryptedStore {
            repository: self.repository,
            store: self.store,
            key,
            recovery_required: Cell::new(true),
            observed: RefCell::new(self.observed),
        }
    }
}

pub(crate) struct EncryptedStore<R: Repository> {
    repository: R,
    store: LocalStoreId,
    key: LocalStoreKey,
    recovery_required: Cell<bool>,
    observed: RefCell<BTreeMap<LocalRecordId, RecordObservation>>,
}

pub(crate) enum GuardedCommitError {
    Before(IntentError),
    Attempted {
        error: IntentError,
        invalidated: bool,
    },
}

impl<R: Repository> EncryptedStore<R> {
    pub fn store_id(&self) -> LocalStoreId {
        self.store
    }

    /// Repository restores the storage barrier before any plaintext is read.
    pub fn open(repository: R, store: LocalStoreId, key: LocalStoreKey) -> Self {
        ClosedStore::new(repository, store).open(key)
    }

    pub fn close(self) -> ClosedStore<R> {
        ClosedStore {
            repository: self.repository,
            store: self.store,
            observed: self.observed.into_inner(),
        }
    }

    /// Resolve an uncertain commit from durable state, never from the old
    /// cache. Individual operations are authenticated lazily on access.
    pub fn recover(&mut self) -> Result<(), IntentError> {
        self.recovery_required.set(true);
        self.repository.recover()?;
        let record = self
            .repository
            .read(STORE_CHECK)?
            .ok_or(IntentError::InvalidStore)?;
        if record.revision != RecordRevision::FIRST {
            return Err(IntentError::InvalidStore);
        }
        let plaintext = open_local_record(
            &self.key,
            Self::binding(
                self.store,
                STORE_CHECK,
                record.revision,
                LocalRecordPurpose::StoreCheck,
            ),
            &record.value,
        )?;
        if plaintext.as_bytes() != store_check(self.store) {
            return Err(IntentError::InvalidStore);
        }
        self.remember(
            STORE_CHECK,
            record.revision,
            Self::fingerprint(&record.value),
            false,
        )?;
        self.recovery_required.set(false);
        Ok(())
    }

    /// Closing the unlocked store drops its K_store copy.
    pub fn into_repository(self) -> R {
        self.repository
    }

    pub fn check_ready(&self) -> Result<(), IntentError> {
        if self.recovery_required.get() {
            Err(IntentError::RecoveryRequired)
        } else {
            Ok(())
        }
    }

    /// Rebuild availability from each original journal observation, without
    /// forgetting any revision or ciphertext already seen by this writer.
    pub fn begin_session_replay(&self) {
        for observation in self.observed.borrow_mut().values_mut() {
            observation.committed = false;
        }
    }

    pub fn record_key(
        &self,
        purpose: LocalRecordPurpose,
        locator: &[u8],
    ) -> Result<LocalRecordId, IntentError> {
        self.check_ready()?;
        let key = self.key.record_id(self.store, purpose, locator);
        if key == STORE_CHECK {
            return Err(IntentError::InvalidStore);
        }
        Ok(key)
    }

    pub fn read<T: WireValue>(
        &self,
        key: LocalRecordId,
        purpose: LocalRecordPurpose,
    ) -> Result<Option<(T, StoredRecord)>, IntentError> {
        self.read_with_guard(key, purpose, &mut || Ok(()))
    }

    pub fn read_with_guard<T: WireValue>(
        &self,
        key: LocalRecordId,
        purpose: LocalRecordPurpose,
        guard: &mut impl FnMut() -> Result<(), IntentError>,
    ) -> Result<Option<(T, StoredRecord)>, IntentError> {
        let record = self.read_record_with_guard(key, guard)?;
        let result = (|| {
            let Some(record) = record else {
                return Ok(None);
            };
            let value = self.open_value(key, purpose, record.revision, &record.value)?;
            self.remember(
                key,
                record.revision,
                Self::fingerprint(&record.value),
                false,
            )?;
            Ok(Some((value, record)))
        })();
        self.record_read_result(result)
    }

    fn read_record_with_guard(
        &self,
        key: LocalRecordId,
        guard: &mut impl FnMut() -> Result<(), IntentError>,
    ) -> Result<Option<StoredRecord>, IntentError> {
        self.check_ready()?;
        guard()?;
        let result = self.repository.read(key);
        let qualification = guard();
        if result.is_err() {
            self.recovery_required.set(true);
        }
        qualification?;
        self.record_read_result((|| {
            let record = result?;
            if record.is_none() && self.observed.borrow().contains_key(&key) {
                return Err(replica_kernel::repository::RepositoryError::Corrupt.into());
            }
            Ok(record)
        })())
    }

    pub fn read_private_key_with_guard<K: ProtectablePrivateKey>(
        &self,
        key: LocalRecordId,
        expected: LocalPrivateKeyId,
        guard: &mut impl FnMut() -> Result<(), IntentError>,
    ) -> Result<Option<K>, IntentError> {
        let record = self.read_record_with_guard(key, guard)?;
        let result = (|| {
            let Some(record) = record else {
                return Ok(None);
            };
            if record.revision != RecordRevision::FIRST {
                return Err(IntentError::InvalidPrivateKey);
            }
            let value = K::open_local(
                &self.key,
                Self::binding(
                    self.store,
                    key,
                    record.revision,
                    LocalRecordPurpose::SoftwarePrivateKey,
                ),
                expected,
                &record.value,
            )?;
            self.remember(
                key,
                record.revision,
                Self::fingerprint(&record.value),
                false,
            )?;
            self.check_committed_effect(key, record.revision)?;
            Ok(Some(value))
        })();
        self.record_read_result(result)
    }

    fn record_read_result<T>(&self, result: Result<T, IntentError>) -> Result<T, IntentError> {
        if result.is_err() {
            // Once a protected-record failure is known, no held service output
            // can bypass recovery merely because it needs no further IO.
            self.recovery_required.set(true);
        }
        result
    }

    pub fn prepare_private_key<K: ProtectablePrivateKey>(
        &self,
        key: LocalRecordId,
        value: &K,
        entropy: &mut impl EntropySource,
    ) -> Result<RecordWrite, IntentError> {
        self.check_ready()?;
        Ok(RecordWrite {
            key,
            expected: None,
            value: value.seal_local(
                &self.key,
                Self::binding(
                    self.store,
                    key,
                    RecordRevision::FIRST,
                    LocalRecordPurpose::SoftwarePrivateKey,
                ),
                entropy,
            )?,
            prunable: false,
        })
    }

    /// Authenticated private data without a database commit or monotonic
    /// revision claim. Each snapshot gets fresh entropy via prepare_write.
    pub fn protect_snapshot<T: WireValue>(
        &self,
        purpose: LocalRecordPurpose,
        locator: &[u8],
        value: &T,
        entropy: &mut impl EntropySource,
    ) -> Result<EncryptedLocalRecordV1, IntentError> {
        let key = self.record_key(purpose, locator)?;
        Ok(self
            .prepare_write(key, purpose, None, value, entropy)?
            .value)
    }

    pub fn open_snapshot<T: WireValue>(
        &self,
        purpose: LocalRecordPurpose,
        locator: &[u8],
        record: &EncryptedLocalRecordV1,
    ) -> Result<T, IntentError> {
        let key = self.record_key(purpose, locator)?;
        self.open_value(key, purpose, RecordRevision::FIRST, record)
    }

    pub(crate) fn seal_raw_record(
        &self,
        key: LocalRecordId,
        revision: RecordRevision,
        purpose: LocalRecordPurpose,
        plaintext: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<EncryptedLocalRecordV1, IntentError> {
        self.check_ready()?;
        Ok(seal_local_record(
            &self.key,
            Self::binding(self.store, key, revision, purpose),
            plaintext,
            entropy,
        )?)
    }

    pub(crate) fn open_raw_record(
        &self,
        key: LocalRecordId,
        revision: RecordRevision,
        purpose: LocalRecordPurpose,
        encrypted: &EncryptedLocalRecordV1,
    ) -> Result<AeadOpenedPlaintext, IntentError> {
        self.check_ready()?;
        Ok(open_local_record(
            &self.key,
            Self::binding(self.store, key, revision, purpose),
            encrypted,
        )?)
    }

    fn open_value<T: WireValue>(
        &self,
        key: LocalRecordId,
        purpose: LocalRecordPurpose,
        revision: RecordRevision,
        record: &EncryptedLocalRecordV1,
    ) -> Result<T, IntentError> {
        let plaintext = open_local_record(
            &self.key,
            Self::binding(self.store, key, revision, purpose),
            record,
        )?;
        Ok(T::from_canonical_bytes(plaintext.as_bytes())?)
    }

    pub fn prepare_write<T: WireValue>(
        &self,
        key: LocalRecordId,
        purpose: LocalRecordPurpose,
        expected: Option<RecordRevision>,
        value: &T,
        entropy: &mut impl EntropySource,
    ) -> Result<RecordWrite, IntentError> {
        self.check_ready()?;
        let revision = match expected {
            Some(revision) => revision
                .next()
                .ok_or(replica_kernel::repository::RepositoryError::CounterExhausted)?,
            None => RecordRevision::FIRST,
        };
        let plaintext = Zeroizing::new(value.to_canonical_bytes());
        Ok(RecordWrite {
            key,
            expected,
            value: seal_local_record(
                &self.key,
                Self::binding(self.store, key, revision, purpose),
                &plaintext,
                entropy,
            )?,
            prunable: false,
        })
    }

    pub fn verify_effect(
        &self,
        key: LocalRecordId,
        revision: RecordRevision,
        fingerprint: ObjectId,
    ) -> Result<(), IntentError> {
        self.verify_effects(&[(key, revision, fingerprint)])
    }

    /// Batch-verify expected stored record revisions and ciphertext fingerprints
    /// using the repository's batch fingerprint reader before populating `observed`.
    pub fn verify_effects(
        &self,
        expected: &[(LocalRecordId, RecordRevision, ObjectId)],
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        if expected.is_empty() {
            return Ok(());
        }
        let keys: Vec<LocalRecordId> = expected.iter().map(|(key, _, _)| *key).collect();
        let actuals = self.repository.read_fingerprints(&keys)?;
        if actuals.len() != expected.len() {
            return Err(IntentError::InvalidSessionState);
        }
        for (&(key, exp_rev, exp_fp), actual) in expected.iter().zip(actuals) {
            let Some((rev, fp)) = actual else {
                return Err(IntentError::InvalidSessionState);
            };
            if rev != exp_rev || fp != exp_fp {
                return Err(IntentError::InvalidSessionState);
            }
            self.remember(key, rev, fp, true)?;
        }
        Ok(())
    }

    pub fn fail_session_state(&self) -> IntentError {
        self.recovery_required.set(true);
        IntentError::InvalidSessionState
    }

    /// AEAD validity alone is not evidence of a confirmed transaction. Reads
    /// cannot promote observations; only commit or original effect replay can.
    pub fn check_committed_effect(
        &self,
        key: LocalRecordId,
        revision: RecordRevision,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        if self
            .observed
            .borrow()
            .get(&key)
            .is_some_and(|known| known.committed && known.revision == revision)
        {
            Ok(())
        } else {
            Err(self.fail_session_state())
        }
    }

    pub fn commit(&mut self, writes: Vec<RecordWrite>) -> Result<(), IntentError> {
        self.commit_with_guard(writes, &mut || Ok(()))
            .map_err(|error| match error {
                GuardedCommitError::Before(error) | GuardedCommitError::Attempted { error, .. } => {
                    error
                }
            })
    }

    pub fn commit_with_guard(
        &mut self,
        writes: Vec<RecordWrite>,
        guard: &mut impl FnMut() -> Result<(), IntentError>,
    ) -> Result<(), GuardedCommitError> {
        self.check_ready().map_err(GuardedCommitError::Before)?;
        let observed: Vec<_> = writes
            .iter()
            .map(|write| {
                Ok((
                    write.key,
                    write.revision()?,
                    Self::fingerprint(&write.value),
                ))
            })
            .collect::<Result<_, replica_kernel::repository::RepositoryError>>()
            .map_err(|error| GuardedCommitError::Before(error.into()))?;
        guard().map_err(GuardedCommitError::Before)?;
        let result = self.repository.commit(&RepositoryTransaction {
            require_empty: false,
            writes,
        });
        let qualification = guard();
        if result.is_err() || qualification.is_err() {
            self.recovery_required.set(true);
        }
        qualification.map_err(|error| GuardedCommitError::Attempted {
            error,
            invalidated: true,
        })?;
        result.map_err(|error| GuardedCommitError::Attempted {
            error: error.into(),
            invalidated: false,
        })?;
        for (key, revision, fingerprint) in observed {
            if let Err(error) = self.remember(key, revision, fingerprint, true) {
                self.recovery_required.set(true);
                return Err(GuardedCommitError::Attempted {
                    error,
                    invalidated: false,
                });
            }
        }
        Ok(())
    }

    /// Delete obsolete keys already superseded by a durable snapshot, then drop
    /// their stale observations from memory so `observed` stays bounded.
    pub fn prune_obsolete_records(&mut self, keys: &[LocalRecordId]) -> Result<(), IntentError> {
        self.check_ready()?;
        if keys.is_empty() {
            return Ok(());
        }
        if keys.contains(&STORE_CHECK) {
            return Err(IntentError::InvalidSessionState);
        }
        if let Err(error) = self.repository.prune_obsolete(keys) {
            self.recovery_required.set(true);
            return Err(error.into());
        }
        let mut observed = self.observed.borrow_mut();
        for key in keys {
            observed.remove(key);
        }
        Ok(())
    }

    // Retain known frontiers even across recovery in this process. AEAD alone
    // cannot detect rolling the entire installation back to an old valid image.
    fn remember(
        &self,
        key: LocalRecordId,
        revision: RecordRevision,
        fingerprint: ObjectId,
        committed: bool,
    ) -> Result<(), IntentError> {
        let mut observed = self.observed.borrow_mut();
        let mut committed = committed;
        if let Some(known) = observed.get(&key) {
            if revision.get() < known.revision.get()
                || (revision == known.revision && fingerprint != known.fingerprint)
            {
                return Err(replica_kernel::repository::RepositoryError::Corrupt.into());
            }
            if revision == known.revision {
                committed |= known.committed;
            }
        }
        observed.insert(
            key,
            RecordObservation {
                revision,
                fingerprint,
                committed,
            },
        );
        Ok(())
    }

    pub(crate) fn fingerprint(record: &EncryptedLocalRecordV1) -> ObjectId {
        ObjectId::for_stored_object(&record.to_canonical_bytes())
    }

    fn binding(
        store: LocalStoreId,
        record: LocalRecordId,
        revision: RecordRevision,
        purpose: LocalRecordPurpose,
    ) -> LocalRecordBinding {
        LocalRecordBinding {
            store,
            record,
            revision,
            purpose,
        }
    }
}

fn store_check(store: LocalStoreId) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(3);
    SchemaVersion.encode(&mut encoder);
    encoder.bytes(b"resource-local-store-check-v1");
    store.encode(&mut encoder);
    encoder.into_bytes()
}

impl<R: replica_kernel::repository::InstallationRepository> EncryptedStore<R> {
    pub(crate) fn publish_startup_completion(
        &mut self,
        plan: protocol_types::LocalBootstrapPlanId,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        self.repository.complete_bootstrap(self.store, plan)?;
        Ok(())
    }
}
