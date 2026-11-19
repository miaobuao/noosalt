use protocol_crypto::ProtectablePrivateKey;
use protocol_types::LocalRecordId;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalPrivateKeyId, LocalRecordPurpose, RecordRevision};
use replica_kernel::Subject;
use replica_kernel::repository::Repository;

use crate::IntentError;
use crate::store::EncryptedStore;

/// Public record locator data, never a signer handle or current qualification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivateKeyBinding {
    pub subject: Subject,
    pub key: LocalPrivateKeyId,
}

impl WireValue for PrivateKeyBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        self.key.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            subject: Subject::decode(decoder)?,
            key: LocalPrivateKeyId::decode(decoder)?,
        })
    }
}

impl PrivateKeyBinding {
    pub(crate) fn record_key(
        &self,
        store: &EncryptedStore<impl Repository>,
    ) -> Result<LocalRecordId, IntentError> {
        store.record_key(
            LocalRecordPurpose::SoftwarePrivateKey,
            &self.to_canonical_bytes(),
        )
    }

    pub(crate) fn load<K: ProtectablePrivateKey>(
        &self,
        store: &EncryptedStore<impl Repository>,
    ) -> Result<Option<K>, IntentError> {
        self.load_with_guard(store, &mut || Ok(()))
    }

    pub(crate) fn load_with_guard<K: ProtectablePrivateKey>(
        &self,
        store: &EncryptedStore<impl Repository>,
        guard: &mut impl FnMut() -> Result<(), IntentError>,
    ) -> Result<Option<K>, IntentError> {
        store.read_private_key_with_guard(self.record_key(store)?, self.key, guard)
    }

    pub(crate) fn status(self) -> PrivateKeyStatus {
        PrivateKeyStatus {
            binding: self,
            revision: RecordRevision::FIRST,
        }
    }
}

/// Exactly one immutable installation material record. Neither an appointment
/// nor platform protection, hardware non-exportability or backup coverage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PrivateKeyStatus {
    pub binding: PrivateKeyBinding,
    pub revision: RecordRevision,
}
