//! Opaque local records and atomic compare-and-write transactions. This port
//! grants no resource authority and makes no body-availability claims.

use std::collections::BTreeSet;
use std::fmt;

use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::local::{EncryptedLocalRecordV1, RecordRevision};
use protocol_types::{LocalRecordId, LocalStoreId, ObjectId};

mod installation;
pub use installation::{BootstrapSnapshot, InstallationDatabaseState, InstallationRepository};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RepositoryError {
    Busy,
    Conflict,
    Corrupt,
    Unavailable,
    /// Recover the storage barrier, then read durable state before retrying.
    OutcomeUnknown,
    InvalidTransaction,
    CounterExhausted,
}

impl fmt::Display for RepositoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RepositoryError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredRecord {
    pub revision: RecordRevision,
    pub value: EncryptedLocalRecordV1,
}

#[derive(Clone)]
pub struct RecordWrite {
    pub key: LocalRecordId,
    /// None means the record must not exist, not an unconditional overwrite.
    pub expected: Option<RecordRevision>,
    pub value: EncryptedLocalRecordV1,
    /// Storage-placement hint indicating the record is ephemeral (such as a
    /// compacted journal entry) and expected to be deleted via `prune_obsolete`.
    pub prunable: bool,
}

impl RecordWrite {
    pub fn revision(&self) -> Result<RecordRevision, RepositoryError> {
        self.expected.map_or(Ok(RecordRevision::FIRST), |revision| {
            revision.next().ok_or(RepositoryError::CounterExhausted)
        })
    }
}

pub struct RepositoryTransaction {
    pub require_empty: bool,
    pub writes: Vec<RecordWrite>,
}

impl RepositoryTransaction {
    pub fn validate(&self) -> Result<(), RepositoryError> {
        let mut keys = BTreeSet::new();
        if self.writes.is_empty() {
            return Err(RepositoryError::InvalidTransaction);
        }
        for write in &self.writes {
            if !keys.insert(write.key) {
                return Err(RepositoryError::InvalidTransaction);
            }
            if write.value.ciphertext.len() < 16 {
                return Err(RepositoryError::InvalidTransaction);
            }
            write.revision()?;
        }
        Ok(())
    }
}

/// One host owns the writer. Implementations accept ciphertext only; they do
/// not interpret requests, permissions, resource facts or protection policy.
pub trait Repository {
    /// Recover transactions and reestablish durability before exposing records,
    /// including after an uncertain commit or a failed namespace barrier.
    fn recover(&mut self) -> Result<(), RepositoryError>;

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError>;

    /// Batch-read `(revision, blake3(canonical_value_bytes))` for session effect
    /// verification without decoding every record payload.
    fn read_fingerprints(
        &self,
        keys: &[LocalRecordId],
    ) -> Result<Vec<Option<(RecordRevision, ObjectId)>>, RepositoryError> {
        let mut out = Vec::with_capacity(keys.len());
        for &key in keys {
            out.push(self.read(key)?.map(|rec| {
                (
                    rec.revision,
                    ObjectId::for_stored_object(&rec.value.to_canonical_bytes()),
                )
            }));
        }
        Ok(out)
    }

    /// Compare all expectations and apply all writes atomically. Ok requires
    /// the platform's durable commit barrier, including namespace durability.
    /// Err must never be interpreted as proof that no commit happened.
    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError>;

    /// Best-effort deletion of obsolete records (such as compacted journal
    /// entries) and optional space reclamation. Callers must only invoke this
    /// after the superseding durable record has already committed.
    fn prune_obsolete(&mut self, keys: &[LocalRecordId]) -> Result<(), RepositoryError> {
        let _ = keys;
        Ok(())
    }
}

/// Read-only concurrent handle for immutable content-addressed ciphertext
/// objects protected by an active `ObjectLease`. Grants no read authority.
pub trait ConcurrentObjectReader: Send {
    fn store_id(&self) -> LocalStoreId;

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError>;
}

/// A host-internal ciphertext port, never a peer's hash-download capability.
/// Publication proves durable bytes, not decryption, file completeness or a
/// recoverable backup. Retention decisions do not belong in this adapter.
pub trait ObjectRepository {
    /// Stable for this adapter's lifetime and read from its persisted namespace,
    /// not relabeled by each caller. It is a binding, never an access token.
    fn store_id(&self) -> LocalStoreId;

    fn recover(&mut self) -> Result<(), RepositoryError>;

    /// Check the exact stored hash and public structure before returning bytes.
    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError>;

    /// Open an optional concurrent read-only handle so callers holding a valid
    /// `ObjectLease` can read immutable objects without holding the writer lock.
    fn concurrent_reader(&self) -> Option<Box<dyn ConcurrentObjectReader + Send>> {
        None
    }

    /// Publish a complete immutable object without overwriting existing bytes.
    /// Ok includes file and namespace barriers. Errors do not prove absence;
    /// callers must preserve transaction roots and recover before retrying.
    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError>;

    /// Publish a batch of immutable objects with a single namespace durability
    /// barrier where the backend supports it.
    fn publish_batch(
        &mut self,
        objects: &[&CipherObjectV1],
    ) -> Result<Vec<ObjectId>, RepositoryError> {
        let mut ids = Vec::with_capacity(objects.len());
        for object in objects {
            ids.push(self.publish(object)?);
        }
        Ok(ids)
    }

    /// Host-only eviction after a durable Deleting mark and a fresh retention
    /// ticket check. Ok includes the namespace barrier, even if already absent.
    /// This is neither a remote delete command nor plaintext secure erasure.
    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError>;

    /// Evict a batch of objects with a single durability/namespace barrier
    /// where the backend supports it.
    fn remove_batch(&mut self, ids: &[ObjectId]) -> Result<(), RepositoryError> {
        for &id in ids {
            self.remove(id)?;
        }
        Ok(())
    }
}
