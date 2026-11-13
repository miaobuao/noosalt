use std::cell::RefCell;
use std::collections::BTreeMap;

use resource_core::Subject;
use resource_core::repository::{RecordWrite, Repository, RepositoryTransaction, StoredRecord};
use resource_crypto::{EntropySource, LocalStoreKey, open_local_record, seal_local_record};
use resource_types::codec::{Encoder, SchemaVersion, WireValue};
use resource_types::local::{LocalRecordBinding, LocalRecordPurpose, RecordRevision};
use resource_types::{LocalRecordId, LocalStoreId, ObjectId, OperationId};
use zeroize::Zeroizing;

use crate::IntentError;
use crate::operation::FileOperation;

const STORE_CHECK: LocalRecordId = LocalRecordId::from_bytes([0; 32]);

pub(crate) struct OperationStore<R: Repository> {
    repository: R,
    store: LocalStoreId,
    key: LocalStoreKey,
    recovery_required: bool,
    observed: RefCell<BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>>,
}

impl<R: Repository> OperationStore<R> {
    /// The host must protect K_store before creating its repository. This only
    /// initializes encrypted workflow storage, not a platform key protector.
    pub fn create(
        mut repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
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
        repository.commit(&RepositoryTransaction {
            require_empty: true,
            writes: vec![RecordWrite {
                key: STORE_CHECK,
                expected: None,
                value,
            }],
        })?;
        Self::open(repository, store, key)
    }

    /// SQLite/WAL recovery belongs to Repository. The host restores control
    /// evidence before using the kernel; no serialized generations are trusted.
    pub fn open(
        repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
    ) -> Result<Self, IntentError> {
        let mut service = Self {
            repository,
            store,
            key,
            recovery_required: true,
            observed: RefCell::default(),
        };
        service.recover()?;
        Ok(service)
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
        self.recovery_required = false;
        Ok(())
    }

    /// Closing the unlocked workflow drops its K_store copy and live plans.
    pub fn into_repository(self) -> R {
        self.repository
    }

    pub fn operation_key(
        &self,
        subject: Subject,
        id: OperationId,
    ) -> Result<LocalRecordId, IntentError> {
        if self.recovery_required {
            return Err(IntentError::RecoveryRequired);
        }
        let mut locator = Encoder::default();
        locator.array(3);
        SchemaVersion.encode(&mut locator);
        subject.encode(&mut locator);
        id.encode(&mut locator);
        let key = self.key.record_id(
            self.store,
            LocalRecordPurpose::FileOperation,
            &locator.into_bytes(),
        );
        if key == STORE_CHECK {
            return Err(IntentError::InvalidOperation);
        }
        Ok(key)
    }

    pub fn read_operation(
        &self,
        key: LocalRecordId,
        subject: Subject,
        id: OperationId,
    ) -> Result<Option<(FileOperation, StoredRecord)>, IntentError> {
        let Some(record) = self.repository.read(key)? else {
            if self.observed.borrow().contains_key(&key) {
                return Err(resource_core::repository::RepositoryError::Corrupt.into());
            }
            return Ok(None);
        };
        let plaintext = open_local_record(
            &self.key,
            Self::binding(
                self.store,
                key,
                record.revision,
                LocalRecordPurpose::FileOperation,
            ),
            &record.value,
        )?;
        let operation = FileOperation::from_canonical_bytes(plaintext.as_bytes())?;
        if operation.subject != subject || operation.id != id {
            return Err(IntentError::InvalidOperation);
        }
        self.remember(key, record.revision, Self::fingerprint(&record.value))?;
        Ok(Some((operation, record)))
    }

    pub fn write_operation(
        &mut self,
        key: LocalRecordId,
        expected: Option<RecordRevision>,
        operation: &FileOperation,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        let revision = match expected {
            Some(revision) => revision
                .next()
                .ok_or(resource_core::repository::RepositoryError::CounterExhausted)?,
            None => RecordRevision::FIRST,
        };
        let plaintext = Zeroizing::new(operation.to_canonical_bytes());
        let value = seal_local_record(
            &self.key,
            Self::binding(self.store, key, revision, LocalRecordPurpose::FileOperation),
            &plaintext,
            entropy,
        )?;
        let fingerprint = Self::fingerprint(&value);
        if let Err(error) = self.repository.commit(&RepositoryTransaction {
            require_empty: false,
            writes: vec![RecordWrite {
                key,
                expected,
                value,
            }],
        }) {
            self.recovery_required = true;
            return Err(error.into());
        }
        self.remember(key, revision, fingerprint)?;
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

    fn fingerprint(record: &resource_types::local::EncryptedLocalRecordV1) -> ObjectId {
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
