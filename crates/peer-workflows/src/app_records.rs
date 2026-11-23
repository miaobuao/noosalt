use protocol_crypto::EntropySource;
use protocol_types::cipher::{CipherHeaderV1, CipherKind, CipherObjectV1, CipherProfile};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{EncryptedLocalRecordV1, LocalRecordPurpose, RecordRevision};
use protocol_types::{AccessDomainId, CanonicalSet, LocalRecordId, ObjectId};
use replica_kernel::Subject;
use replica_kernel::repository::{
    InstallationRepository, ObjectRepository, Repository, RepositoryError, StoredRecord,
};

use crate::store::EncryptedStore;
use crate::{Host, IntentError, ProductError, ResourceSession};

const INLINE_APP_RECORD_MAX_BYTES: usize = 4096;

/// Tombstone-preserving envelope for encrypted local application records.
/// Small metadata stays inline in `Repository` (`STORE_RECORDS` on Web);
/// large payloads and `/local/apps/pkg/*` files offload into `ObjectRepository`
/// (`STORE_OBJECTS` on Web) so IndexedDB startup hydration stays lightweight.
#[derive(Clone, Debug, Eq, PartialEq)]
enum LocalAppEnvelope {
    Present(Vec<u8>),
    Deleted,
    ExternalObject(ObjectId),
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
            Self::ExternalObject(id) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                id.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (fields, decoder.unsigned()?) {
            (3, 0) => Ok(Self::Present(decoder.bytes()?.to_vec())),
            (2, 1) => Ok(Self::Deleted),
            (3, 2) => Ok(Self::ExternalObject(ObjectId::decode(decoder)?)),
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

fn should_store_externally(purpose: LocalRecordPurpose, key: &[u8], value: &[u8]) -> bool {
    value.len() > INLINE_APP_RECORD_MAX_BYTES
        || (purpose == LocalRecordPurpose::LocalFsEntry
            && key.starts_with(b"noosalt-localfs-v1:entry:/apps/pkg/"))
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

fn app_external_payload_key<R: Repository>(
    store: &EncryptedStore<R>,
    purpose: LocalRecordPurpose,
    subject: Subject,
    key: &[u8],
) -> Result<LocalRecordId, IntentError> {
    let mut locator = Encoder::default();
    locator.array(4);
    SchemaVersion.encode(&mut locator);
    locator.unsigned(1);
    subject.encode(&mut locator);
    locator.bytes(key);
    store.record_key(purpose, &locator.into_bytes())
}

pub(crate) fn read_app_record<R: Repository>(
    session: &ResourceSession<R>,
    objects: &impl ObjectRepository,
    subject: Subject,
    purpose: LocalRecordPurpose,
    key: &[u8],
) -> Result<Option<Vec<u8>>, ProductError> {
    ensure_app_purpose(purpose)?;
    let (_, store) = session.parts()?;
    let record_id = app_record_key(store, purpose, subject, key)?;
    let Some((envelope, stored)) = store.read::<LocalAppEnvelope>(record_id, purpose)? else {
        return Ok(None);
    };
    match envelope {
        LocalAppEnvelope::Present(bytes) => Ok(Some(bytes)),
        LocalAppEnvelope::Deleted => Ok(None),
        LocalAppEnvelope::ExternalObject(oid) => {
            if store.store_id() != objects.store_id() {
                return Err(IntentError::InvalidStore.into());
            }
            let obj = objects
                .read(oid)?
                .ok_or(IntentError::MissingFileObject(oid))?;
            let expected_domain = AccessDomainId::from_bytes(*store.store_id().as_bytes());
            if obj.header.kind != CipherKind::DataChunk
                || obj.header.domain_id != expected_domain
                || obj.header.cipher_profile != CipherProfile::Blake3Ed25519XChaCha20Poly1305
                || !obj.header.storage_children.as_slice().is_empty()
                || obj.validate().is_err()
            {
                return Err(IntentError::Repository(RepositoryError::Corrupt).into());
            }
            let expected_len = obj.header.plaintext_length;
            let payload_key = app_external_payload_key(store, purpose, subject, key)?;
            let plaintext = store.open_raw_record(
                payload_key,
                stored.revision,
                purpose,
                &EncryptedLocalRecordV1 {
                    nonce: obj.header.nonce,
                    ciphertext: obj.ciphertext,
                },
            )?;
            if u64::try_from(plaintext.as_bytes().len()).ok() != Some(expected_len) {
                return Err(IntentError::Repository(RepositoryError::Corrupt).into());
            }
            Ok(Some(plaintext.as_bytes().to_vec()))
        }
    }
}

pub(crate) fn write_app_record<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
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
    let prev_rev = prev.as_ref().map(|(_, record)| record.revision);
    let prev_ext_oid = match &prev {
        Some((LocalAppEnvelope::ExternalObject(oid), _)) => Some(*oid),
        _ => None,
    };

    let next_rev = match prev_rev {
        Some(rev) => rev.next().ok_or(RepositoryError::CounterExhausted)?,
        None => RecordRevision::FIRST,
    };

    let (envelope, new_ext_oid) = if should_store_externally(purpose, key, value) {
        if store.store_id() != objects.store_id() {
            return Err(IntentError::InvalidStore.into());
        }
        objects.recover()?;
        let payload_key = app_external_payload_key(store, purpose, subject, key)?;
        let sealed = store.seal_raw_record(payload_key, next_rev, purpose, value, entropy)?;
        let plaintext_length =
            u64::try_from(value.len()).map_err(|_| ProductError::InvalidInput)?;
        let obj = CipherObjectV1 {
            header: CipherHeaderV1 {
                kind: CipherKind::DataChunk,
                domain_id: AccessDomainId::from_bytes(*store.store_id().as_bytes()),
                cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
                plaintext_length,
                storage_children: CanonicalSet::new(Vec::new()),
                nonce: sealed.nonce,
            },
            ciphertext: sealed.ciphertext,
        };
        let oid = objects.publish(&obj)?;
        (LocalAppEnvelope::ExternalObject(oid), Some(oid))
    } else {
        (LocalAppEnvelope::Present(value.to_vec()), None)
    };

    let write = store.prepare_write(record_id, purpose, prev_rev, &envelope, entropy)?;
    store.commit(vec![write])?;

    if let Some(old_oid) = prev_ext_oid
        && Some(old_oid) != new_ext_oid
    {
        objects.recover()?;
        objects.remove(old_oid)?;
    }
    Ok(())
}

pub(crate) fn tombstone_app_record<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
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
    let prev_ext_oid = match envelope {
        LocalAppEnvelope::ExternalObject(oid) => Some(oid),
        _ => None,
    };
    let write = store.prepare_write(
        record_id,
        purpose,
        Some(record.revision),
        &LocalAppEnvelope::Deleted,
        entropy,
    )?;
    store.commit(vec![write])?;
    if let Some(old_oid) = prev_ext_oid {
        if store.store_id() != objects.store_id() {
            return Err(IntentError::InvalidStore.into());
        }
        objects.recover()?;
        objects.remove(old_oid)?;
    }
    Ok(())
}

impl<R: InstallationRepository, O: ObjectRepository> Host<R, O> {
    pub fn get_local_app_record(
        &mut self,
        purpose: LocalRecordPurpose,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, ProductError> {
        ensure_app_purpose(purpose)?;
        self.with_session_and_objects(|session, objects, caller| {
            let subject = session.kernel()?.caller_subject(caller)?;
            read_app_record(session, objects, subject, purpose, key)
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
        self.with_session_and_objects(|session, objects, caller| {
            let subject = session.kernel()?.caller_subject(caller)?;
            write_app_record(session, objects, subject, purpose, key, value, entropy)
        })
    }

    pub fn delete_local_app_record(
        &mut self,
        purpose: LocalRecordPurpose,
        key: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<(), ProductError> {
        ensure_app_purpose(purpose)?;
        self.with_session_and_objects(|session, objects, caller| {
            let subject = session.kernel()?.caller_subject(caller)?;
            tombstone_app_record(session, objects, subject, purpose, key, entropy)
        })
    }
}
