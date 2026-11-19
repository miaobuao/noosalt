use protocol_crypto::DomainIndexKey;
use protocol_types::LocalRecordId;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use replica_kernel::Subject;
use replica_kernel::keys::{DomainIndexBinding, PhaseSecretBinding};
use replica_kernel::repository::Repository;

use crate::IntentError;
use crate::store::EncryptedStore;

pub(crate) const PURPOSE: LocalRecordPurpose = LocalRecordPurpose::DomainIndexKey;

/// One durable material record, not current authority, complete CryptoReady,
/// recoverable backup or a successful file save.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainIndexStatus {
    pub binding: DomainIndexBinding,
    pub revision: RecordRevision,
}

pub(crate) struct StoredDomainIndexKey {
    pub binding: DomainIndexBinding,
    pub key: DomainIndexKey,
}

impl StoredDomainIndexKey {
    pub fn key(
        store: &EncryptedStore<impl Repository>,
        binding: &DomainIndexBinding,
    ) -> Result<LocalRecordId, IntentError> {
        store.record_key(PURPOSE, &binding.to_canonical_bytes())
    }

    pub fn load(
        store: &EncryptedStore<impl Repository>,
        binding: &DomainIndexBinding,
    ) -> Result<Option<Self>, IntentError> {
        Self::load_with_guard(store, binding, &mut || Ok(()))
    }

    pub fn load_with_guard(
        store: &EncryptedStore<impl Repository>,
        binding: &DomainIndexBinding,
        guard: &mut impl FnMut() -> Result<(), IntentError>,
    ) -> Result<Option<Self>, IntentError> {
        let key = Self::key(store, binding)?;
        let Some((record, stored)) = store.read_with_guard::<Self>(key, PURPOSE, guard)? else {
            return Ok(None);
        };
        if record.binding != *binding || stored.revision != RecordRevision::FIRST {
            return Err(IntentError::InvalidDomainIndexKey);
        }
        store.check_committed_effect(key, stored.revision)?;
        Ok(Some(record))
    }
}

impl WireValue for StoredDomainIndexKey {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.binding.encode(encoder);
        encoder.bytes(self.key.expose_secret());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let binding = DomainIndexBinding::decode(decoder)?;
        let key = DomainIndexKey::from_bytes(binding.domain, decoder.fixed_bytes()?);
        if !key.verify_commitment(binding.commitment) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { binding, key })
    }
}

/// Exact receipt source for original observation-order replay, not a handle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DomainIndexObservation {
    pub subject: Subject,
    pub binding: DomainIndexBinding,
    pub source: PhaseSecretBinding,
}

impl WireValue for DomainIndexObservation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        self.binding.encode(encoder);
        self.source.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            subject: Subject::decode(decoder)?,
            binding: DomainIndexBinding::decode(decoder)?,
            source: PhaseSecretBinding::decode(decoder)?,
        })
    }
}

#[cfg(test)]
mod tests;
