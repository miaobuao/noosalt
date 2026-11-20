use protocol_crypto::EntropySource;
use protocol_types::LocalRecordId;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::LocalRecordPurpose;
use replica_kernel::Subject;
use replica_kernel::repository::{
    InstallationRepository, ObjectRepository, Repository, StoredRecord,
};

use crate::store::EncryptedStore;
use crate::{Host, IntentError, ProductError, ResourceSession};

/// Tombstone-preserving envelope for encrypted local application records.
/// Deleting writes `Deleted` at the next `RecordRevision` rather than dropping
/// rows from `Repository`, preserving `EncryptedStore` anti-rollback checks.
#[derive(Clone, Debug, Eq, PartialEq)]
enum LocalAppEnvelope {
    Present(Vec<u8>),
    Deleted,
}

impl WireValue for LocalAppEnvelope {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Present(bytes) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encoder.bytes(bytes);
            }
            Self::Deleted => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (fields, decoder.unsigned()?) {
            (3, 0) => Ok(Self::Present(decoder.bytes()?.to_vec())),
            (2, 1) => Ok(Self::Deleted),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

fn ensure_app_purpose(purpose: LocalRecordPurpose) -> Result<(), ProductError> {
    if matches!(
        purpose,
        LocalRecordPurpose::AppGrant
            | LocalRecordPurpose::AppPin
            | LocalRecordPurpose::AppVarEntry
            | LocalRecordPurpose::LocalFsEntry
    ) {
        Ok(())
    } else {
        Err(ProductError::InvalidInput)
    }
}

fn app_record_key<R: Repository>(
    store: &EncryptedStore<R>,
    purpose: LocalRecordPurpose,
    subject: Subject,
    key: &[u8],
) -> Result<LocalRecordId, IntentError> {
    let mut locator = Encoder::default();
    locator.array(3);
    SchemaVersion.encode(&mut locator);
    subject.encode(&mut locator);
    locator.bytes(key);
    store.record_key(purpose, &locator.into_bytes())
}

pub(crate) fn read_app_record<R: Repository>(
    session: &ResourceSession<R>,
    subject: Subject,
    purpose: LocalRecordPurpose,
    key: &[u8],
) -> Result<Option<Vec<u8>>, ProductError> {
    ensure_app_purpose(purpose)?;
    let (_, store) = session.parts()?;
    let record_id = app_record_key(store, purpose, subject, key)?;
    let Some((envelope, _)) = store.read::<LocalAppEnvelope>(record_id, purpose)? else {
        return Ok(None);
    };
    Ok(match envelope {
        LocalAppEnvelope::Present(bytes) => Some(bytes),
        LocalAppEnvelope::Deleted => None,
    })
}

pub(crate) fn write_app_record<R: Repository>(
    session: &mut ResourceSession<R>,
    subject: Subject,
    purpose: LocalRecordPurpose,
    key: &[u8],
    value: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    ensure_app_purpose(purpose)?;
    let (_, store) = session.parts_mut()?;
    let record_id = app_record_key(store, purpose, subject, key)?;
    let prev: Option<(LocalAppEnvelope, StoredRecord)> = store.read(record_id, purpose)?;
    let expected = prev.map(|(_, record)| record.revision);
    let write = store.prepare_write(
        record_id,
        purpose,
        expected,
        &LocalAppEnvelope::Present(value.to_vec()),
        entropy,
    )?;
    store.commit(vec![write])?;
    Ok(())
}

pub(crate) fn tombstone_app_record<R: Repository>(
    session: &mut ResourceSession<R>,
    subject: Subject,
    purpose: LocalRecordPurpose,
    key: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    ensure_app_purpose(purpose)?;
    let (_, store) = session.parts_mut()?;
    let record_id = app_record_key(store, purpose, subject, key)?;
    let prev: Option<(LocalAppEnvelope, StoredRecord)> = store.read(record_id, purpose)?;
    let Some((envelope, record)) = prev else {
        return Ok(());
    };
    if matches!(envelope, LocalAppEnvelope::Deleted) {
        return Ok(());
    }
    let write = store.prepare_write(
        record_id,
        purpose,
        Some(record.revision),
        &LocalAppEnvelope::Deleted,
        entropy,
    )?;
    store.commit(vec![write])?;
    Ok(())
}

impl<R: InstallationRepository, O: ObjectRepository> Host<R, O> {
    pub fn get_local_app_record(
        &mut self,
        purpose: LocalRecordPurpose,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, ProductError> {
        ensure_app_purpose(purpose)?;
        self.with_session_and_objects(|session, _, caller| {
            let subject = session.kernel()?.caller_subject(caller)?;
            read_app_record(session, subject, purpose, key)
        })
    }

    pub fn put_local_app_record(
        &mut self,
        purpose: LocalRecordPurpose,
        key: &[u8],
        value: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<(), ProductError> {
        ensure_app_purpose(purpose)?;
        self.with_session_and_objects(|session, _, caller| {
            let subject = session.kernel()?.caller_subject(caller)?;
            write_app_record(session, subject, purpose, key, value, entropy)
        })
    }

    pub fn delete_local_app_record(
        &mut self,
        purpose: LocalRecordPurpose,
        key: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<(), ProductError> {
        ensure_app_purpose(purpose)?;
        self.with_session_and_objects(|session, _, caller| {
            let subject = session.kernel()?.caller_subject(caller)?;
            tombstone_app_record(session, subject, purpose, key, entropy)
        })
    }
}
