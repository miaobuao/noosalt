use protocol_crypto::open_local_record;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion};
use protocol_types::local::EncryptedLocalRecordV1;

use super::*;

const PURPOSE: &[u8] = b"resource-session-creation-v1";

/// Exact initial ciphertexts, without K_store or runtime authority. Hosts must
/// durably retain this plan before the first commit if they need cold retries.
/// Replay is allowed; this is not permission to reset or recreate an existing
/// installation, nor a latest observation or initialization-completion receipt.
pub struct SessionCreationPlan {
    store: LocalStoreId,
    check: EncryptedLocalRecordV1,
    frontier: EncryptedLocalRecordV1,
}

impl SessionCreationPlan {
    pub fn store_id(&self) -> LocalStoreId {
        self.store
    }
}

impl WireValue for SessionCreationPlan {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        encoder.bytes(PURPOSE);
        self.store.encode(encoder);
        self.check.encode(encoder);
        self.frontier.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != PURPOSE {
            return Err(DecodeError::UnsupportedProfile);
        }
        Ok(Self {
            store: LocalStoreId::decode(decoder)?,
            check: EncryptedLocalRecordV1::decode(decoder)?,
            frontier: EncryptedLocalRecordV1::decode(decoder)?,
        })
    }
}

impl<R: Repository> SessionCreation<R> {
    pub(crate) fn resume_committed(
        repository: R,
        key: crate::ProtectedStoreKey,
        plan: SessionCreationPlan,
    ) -> Result<Self, Box<SessionCreationFailure<R>>> {
        let mut creation = Self::resume(repository, key.store_id(), key.into_key(), plan)?;
        // The durable handoff already happened. Missing records can no longer
        // be an uncommitted outcome; reuse reconciliation but forbid all writes.
        creation.state = CreationState::Committed;
        Ok(creation)
    }

    pub(crate) fn canonical_plan_length() -> usize {
        let store = LocalStoreId::from_bytes([0; 32]);
        let record = |plaintext: Vec<u8>| EncryptedLocalRecordV1 {
            nonce: protocol_types::cipher::ObjectNonce::from_bytes([0; 24]),
            ciphertext: vec![0; plaintext.len() + 16],
        };
        SessionCreationPlan {
            store,
            check: record(store_check(store)),
            frontier: record(SessionFrontier::default().to_canonical_bytes()),
        }
        .to_canonical_bytes()
        .len()
    }

    /// Prepare without repository IO. Entropy failure keeps the original
    /// ciphertext prefix. Repeated preparation reuses exactly the same plan.
    /// A commit attempt ends this boundary: retain the already persisted plan
    /// and in-process failure, rather than snapshotting away known observations.
    pub fn prepare_plan(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<SessionCreationPlan, IntentError> {
        match &self.state {
            CreationState::Preparing => {}
            CreationState::Rejected(error) => return Err(error.clone()),
            _ => return Err(IntentError::InvalidSessionState),
        }
        self.prepare_transaction(entropy)?;
        Ok(SessionCreationPlan {
            store: self.store.store,
            check: self.transaction.writes[0].value.clone(),
            frontier: self.transaction.writes[1].value.clone(),
        })
    }

    pub(crate) fn resume(
        repository: R,
        store: LocalStoreId,
        key: LocalStoreKey,
        plan: SessionCreationPlan,
    ) -> Result<Self, Box<SessionCreationFailure<R>>> {
        let mut creation = Self::new(repository, store, key);
        match creation.authenticate_plan(plan) {
            Ok(()) => Ok(creation),
            Err(error) => {
                creation.state = CreationState::Rejected(error.clone());
                Err(Box::new(SessionCreationFailure { creation, error }))
            }
        }
    }

    fn authenticate_plan(&mut self, plan: SessionCreationPlan) -> Result<(), IntentError> {
        if plan.store != self.store.store {
            return Err(IntentError::InvalidStore);
        }
        let mut writes = Vec::new();
        for ((key, purpose, expected), value) in self
            .initial_records()?
            .into_iter()
            .zip([plan.check, plan.frontier])
        {
            let plaintext = open_local_record(
                &self.store.key,
                EncryptedStore::<R>::binding(self.store.store, key, RecordRevision::FIRST, purpose),
                &value,
            )?;
            if plaintext.as_bytes() != expected {
                return Err(IntentError::InvalidStore);
            }
            writes.push(RecordWrite {
                key,
                expected: None,
                value,
                prunable: false,
            });
        }
        self.transaction.writes = writes;
        // A cold plan cannot know which side of the original commit survived.
        // The same creation reconciliation must finish the repository barrier
        // and compare both original effects before considering any write.
        self.state = CreationState::Uncertain(RepositoryError::OutcomeUnknown);
        Ok(())
    }
}

impl<R: replica_kernel::repository::InstallationRepository> SessionCreation<R> {
    pub(crate) fn persist_startup_plan(&mut self, plan: &[u8]) -> Result<(), IntentError> {
        self.store
            .repository
            .save_bootstrap_plan(self.store.store, plan)?;
        self.store.repository.prepare_database()?;
        Ok(())
    }
}
