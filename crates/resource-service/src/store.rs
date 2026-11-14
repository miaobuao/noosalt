use std::cell::RefCell;
use std::collections::BTreeMap;

use resource_core::repository::{RecordWrite, Repository, RepositoryTransaction, StoredRecord};
use resource_crypto::{
    EntropySource, LocalStoreKey, ProtectablePrivateKey, open_local_record, seal_local_record,
};
use resource_types::codec::{Encoder, SchemaVersion, WireValue};
use resource_types::local::{
    EncryptedLocalRecordV1, LocalPrivateKeyId, LocalRecordBinding, LocalRecordPurpose,
    RecordRevision,
};
use resource_types::{LocalRecordId, LocalStoreId, ObjectId};
use zeroize::Zeroizing;

use crate::IntentError;

const STORE_CHECK: LocalRecordId = LocalRecordId::from_bytes([0; 32]);

/// No K_store or decrypted records. Preserve the writer and observations when
/// dropping an unlocked session; a lock must not reset rollback detection.
pub(crate) struct ClosedStore<R: Repository> {
    repository: R,
    store: LocalStoreId,
    observed: BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>,
}

impl<R: Repository> ClosedStore<R> {
    pub fn new(repository: R, store: LocalStoreId) -> Self {
        Self {
            repository,
            store,
            observed: BTreeMap::new(),
        }
    }

    pub fn store_id(&self) -> LocalStoreId {
        self.store
    }

    pub fn open(self, key: LocalStoreKey) -> EncryptedStore<R> {
        EncryptedStore {
            repository: self.repository,
            store: self.store,
            key,
            recovery_required: true,
            observed: RefCell::new(self.observed),
        }
    }
}

pub(crate) struct EncryptedStore<R: Repository> {
    repository: R,
    store: LocalStoreId,
    key: LocalStoreKey,
    recovery_required: bool,
    observed: RefCell<BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>>,
}

impl<R: Repository> EncryptedStore<R> {
    pub fn store_id(&self) -> LocalStoreId {
        self.store
    }

    /// The host must protect K_store before creating its repository. This only
    /// initializes encrypted workflow storage, not a platform key protector.
    pub fn create(
        mut repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
        initial: &[(LocalRecordPurpose, &[u8], &[u8])],
        entropy: &mut impl EntropySource,
    ) -> Result<Self, IntentError> {
        let value = seal_local_record(
            &key,
            Self::binding(
                store,
                STORE_CHECK,
                RecordRevision::FIRST,
                LocalRecordPurpose::StoreCheck,
            ),
            &Self::store_check(store),
            entropy,
        )?;
        let mut writes = vec![RecordWrite {
            key: STORE_CHECK,
            expected: None,
            value,
        }];
        for (purpose, locator, plaintext) in initial {
            let record = key.record_id(store, *purpose, locator);
            if record == STORE_CHECK {
                return Err(IntentError::InvalidStore);
            }
            writes.push(RecordWrite {
                key: record,
                expected: None,
                value: seal_local_record(
                    &key,
                    Self::binding(store, record, RecordRevision::FIRST, *purpose),
                    plaintext,
                    entropy,
                )?,
            });
        }
        repository.commit(&RepositoryTransaction {
            require_empty: true,
            writes,
        })?;
        Ok(Self::open(repository, store, key))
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
        self.recovery_required = true;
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
        if plaintext.as_bytes() != Self::store_check(self.store) {
            return Err(IntentError::InvalidStore);
        }
        self.remember(
            STORE_CHECK,
            record.revision,
            Self::fingerprint(&record.value),
        )?;
        self.recovery_required = false;
        Ok(())
    }

    /// Closing the unlocked store drops its K_store copy.
    pub fn into_repository(self) -> R {
        self.repository
    }

    pub fn check_ready(&self) -> Result<(), IntentError> {
        if self.recovery_required {
            Err(IntentError::RecoveryRequired)
        } else {
            Ok(())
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
        let Some(record) = self.read_record(key)? else {
            return Ok(None);
        };
        let value = self.open_value(key, purpose, record.revision, &record.value)?;
        self.remember(key, record.revision, Self::fingerprint(&record.value))?;
        Ok(Some((value, record)))
    }

    fn read_record(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, IntentError> {
        self.check_ready()?;
        let record = self.repository.read(key)?;
        if record.is_none() && self.observed.borrow().contains_key(&key) {
            return Err(resource_core::repository::RepositoryError::Corrupt.into());
        }
        Ok(record)
    }

    pub fn read_private_key<K: ProtectablePrivateKey>(
        &self,
        key: LocalRecordId,
        expected: LocalPrivateKeyId,
    ) -> Result<Option<K>, IntentError> {
        let Some(record) = self.read_record(key)? else {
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
        self.remember(key, record.revision, Self::fingerprint(&record.value))?;
        Ok(Some(value))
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
                .ok_or(resource_core::repository::RepositoryError::CounterExhausted)?,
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
        })
    }

    pub fn verify_effect(
        &self,
        key: LocalRecordId,
        revision: RecordRevision,
        fingerprint: ObjectId,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        let record = self
            .repository
            .read(key)?
            .ok_or(IntentError::InvalidSessionState)?;
        let actual = Self::fingerprint(&record.value);
        if record.revision != revision || actual != fingerprint {
            return Err(IntentError::InvalidSessionState);
        }
        self.remember(key, revision, actual)
    }

    pub fn commit(&mut self, writes: Vec<RecordWrite>) -> Result<(), IntentError> {
        self.check_ready()?;
        let observed: Vec<_> = writes
            .iter()
            .map(|write| {
                Ok((
                    write.key,
                    write.revision()?,
                    Self::fingerprint(&write.value),
                ))
            })
            .collect::<Result<_, resource_core::repository::RepositoryError>>()?;
        if let Err(error) = self.repository.commit(&RepositoryTransaction {
            require_empty: false,
            writes,
        }) {
            self.recovery_required = true;
            return Err(error.into());
        }
        for (key, revision, fingerprint) in observed {
            if let Err(error) = self.remember(key, revision, fingerprint) {
                self.recovery_required = true;
                return Err(error);
            }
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
    ) -> Result<(), IntentError> {
        let mut observed = self.observed.borrow_mut();
        if let Some((known_revision, known_fingerprint)) = observed.get(&key)
            && (revision.get() < known_revision.get()
                || (revision == *known_revision && fingerprint != *known_fingerprint))
        {
            return Err(resource_core::repository::RepositoryError::Corrupt.into());
        }
        observed.insert(key, (revision, fingerprint));
        Ok(())
    }

    fn fingerprint(record: &EncryptedLocalRecordV1) -> ObjectId {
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

    fn store_check(store: LocalStoreId) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(3);
        SchemaVersion.encode(&mut encoder);
        encoder.bytes(b"resource-local-store-check-v1");
        store.encode(&mut encoder);
        encoder.into_bytes()
    }
}
