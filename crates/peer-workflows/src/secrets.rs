use protocol_crypto::PhaseSecret;
use protocol_types::DomainControlId;
use protocol_types::LocalRecordId;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use replica_kernel::Subject;
use replica_kernel::keys::PhaseSecretBinding;
use replica_kernel::repository::Repository;

use crate::IntentError;
use crate::store::EncryptedStore;

pub(crate) const PURPOSE: LocalRecordPurpose = LocalRecordPurpose::DomainPhaseSecret;

/// A durable local record, not current authority, complete CryptoReady, a
/// platform-protected K_store, a file-save receipt or a recoverable backup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhaseSecretStatus {
    pub binding: PhaseSecretBinding,
    pub revision: RecordRevision,
}

pub(crate) struct StoredPhaseSecret {
    pub binding: PhaseSecretBinding,
    pub secret: PhaseSecret,
}

impl StoredPhaseSecret {
    pub fn key(
        store: &EncryptedStore<impl Repository>,
        binding: &PhaseSecretBinding,
    ) -> Result<LocalRecordId, IntentError> {
        store.record_key(PURPOSE, &binding.to_canonical_bytes())
    }

    pub fn load(
        store: &EncryptedStore<impl Repository>,
        binding: &PhaseSecretBinding,
    ) -> Result<Option<Self>, IntentError> {
        Self::load_with_guard(store, binding, &mut || Ok(()))
    }

    pub fn load_with_guard(
        store: &EncryptedStore<impl Repository>,
        binding: &PhaseSecretBinding,
        guard: &mut impl FnMut() -> Result<(), IntentError>,
    ) -> Result<Option<Self>, IntentError> {
        let key = Self::key(store, binding)?;
        let Some((record, stored)) = store.read_with_guard::<Self>(key, PURPOSE, guard)? else {
            return Ok(None);
        };
        if record.binding != *binding || stored.revision != RecordRevision::FIRST {
            return Err(IntentError::InvalidPhaseSecret);
        }
        store.check_committed_effect(key, stored.revision)?;
        Ok(Some(record))
    }
}

impl WireValue for StoredPhaseSecret {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.binding.encode(encoder);
        encoder.bytes(self.secret.expose_secret());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let record = Self {
            binding: PhaseSecretBinding::decode(decoder)?,
            secret: PhaseSecret::from_bytes(decoder.fixed_bytes()?),
        };
        if !record
            .secret
            .verify_commitment(&record.binding.context, record.binding.commitment)
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(record)
    }
}

/// Reverified at its original control frontier; contains no key or capability.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PhaseSecretObservation {
    pub subject: Subject,
    pub binding: PhaseSecretBinding,
}

impl WireValue for PhaseSecretObservation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        self.binding.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            subject: Subject::decode(decoder)?,
            binding: PhaseSecretBinding::decode(decoder)?,
        })
    }
}

/// Original receipt evidence is the exact explicit grant, not merely a source
/// query or existing material. Receipt alone grants no current output access.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HistoricalPhaseSecretObservation {
    pub subject: Subject,
    pub grant: DomainControlId,
    pub binding: PhaseSecretBinding,
}

impl WireValue for HistoricalPhaseSecretObservation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        self.grant.encode(encoder);
        self.binding.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            subject: Subject::decode(decoder)?,
            grant: DomainControlId::decode(decoder)?,
            binding: PhaseSecretBinding::decode(decoder)?,
        })
    }
}

/// An original phase distribution, distinct from an explicit history grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PhaseMaterialObservation {
    pub subject: Subject,
    pub policy: DomainControlId,
    pub binding: PhaseSecretBinding,
}

impl WireValue for PhaseMaterialObservation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        self.policy.encode(encoder);
        self.binding.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            subject: Subject::decode(decoder)?,
            policy: DomainControlId::decode(decoder)?,
            binding: PhaseSecretBinding::decode(decoder)?,
        })
    }
}

#[cfg(test)]
mod tests;
