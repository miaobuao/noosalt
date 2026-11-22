use std::collections::BTreeMap;

use protocol_crypto::EntropySource;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::{
    AccessDomainId, DomainVisibility, EntryId, EntryName, FactId, FileVersionId, IntentNonce,
    LocalRecordId, OperationId, ProtocolProfileId, ResourceId, ResourceRef, SpaceId, UserId,
};
use replica_kernel::Subject;
use replica_kernel::authority::Role;
use replica_kernel::repository::{Repository, StoredRecord};

use crate::DirectoryEditBasis;
use crate::store::EncryptedStore;
use crate::{IntentError, ResourceSession};

use super::ProductError;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CreateDomainWorkflow {
    pub domain: AccessDomainId,
    pub profile: ProtocolProfileId,
    pub visibility: DomainVisibility,
    pub domain_nonce: IntentNonce,
    pub rotate_nonce: IntentNonce,
    pub completed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CreateSpaceWorkflow {
    pub space: SpaceId,
    pub profile: ProtocolProfileId,
    pub visibility: DomainVisibility,
    pub name: EntryName,
    pub domain_nonce: IntentNonce,
    pub rotate_nonce: IntentNonce,
    pub seal_nonce: IntentNonce,
    pub completed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct MoveEntryWorkflow {
    pub source_directory: ResourceRef,
    pub entry: EntryId,
    pub destination_directory: ResourceRef,
    pub requested_name: Option<EntryName>,
    pub resolved_name: EntryName,
    pub target: ResourceRef,
    pub source_basis: DirectoryEditBasis,
    pub created_entry: Option<EntryId>,
    pub create_fact: Option<FactId>,
    pub remove_fact: Option<FactId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ShareFileWorkflow {
    pub source: ResourceRef,
    pub requested_version: Option<FileVersionId>,
    pub source_version: FileVersionId,
    pub new_domain: AccessDomainId,
    pub new_resource: ResourceId,
    pub profile: ProtocolProfileId,
    pub recipients: BTreeMap<UserId, Role>,
    pub mount_in: Option<(ResourceRef, EntryName)>,
    pub domain_nonce: IntentNonce,
    pub member_nonces: BTreeMap<UserId, IntentNonce>,
    pub rotate_nonce: IntentNonce,
    pub seal_nonce: IntentNonce,
    pub completed_version: Option<FileVersionId>,
    pub mounted_entry: Option<(EntryId, FactId)>,
    pub completed: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ProductWorkflowState {
    CreateDomain(CreateDomainWorkflow),
    CreateSpace(CreateSpaceWorkflow),
    MoveEntry(Box<MoveEntryWorkflow>),
    ShareFile(Box<ShareFileWorkflow>),
}

pub(crate) struct ProductOperation {
    pub subject: Subject,
    pub id: OperationId,
    pub state: ProductWorkflowState,
}

impl ProductOperation {
    fn key(
        store: &EncryptedStore<impl Repository>,
        subject: Subject,
        id: OperationId,
    ) -> Result<LocalRecordId, IntentError> {
        let mut locator = Encoder::default();
        locator.array(3);
        SchemaVersion.encode(&mut locator);
        subject.encode(&mut locator);
        id.encode(&mut locator);
        store.record_key(LocalRecordPurpose::ProductOperation, &locator.into_bytes())
    }

    pub fn load(
        session: &ResourceSession<impl Repository>,
        subject: Subject,
        id: OperationId,
    ) -> Result<Option<(Self, StoredRecord)>, ProductError> {
        let (_, store) = session.parts()?;
        let key = Self::key(store, subject, id)?;
        let Some((operation, record)) =
            store.read::<Self>(key, LocalRecordPurpose::ProductOperation)?
        else {
            return Ok(None);
        };
        if operation.subject != subject || operation.id != id {
            return Err(IntentError::InvalidOperation.into());
        }
        Ok(Some((operation, record)))
    }

    pub fn save(
        &self,
        session: &mut ResourceSession<impl Repository>,
        expected: Option<RecordRevision>,
        entropy: &mut impl EntropySource,
    ) -> Result<RecordRevision, ProductError> {
        let (_, store) = session.parts_mut()?;
        let key = Self::key(store, self.subject, self.id)?;
        let write = store.prepare_write(
            key,
            LocalRecordPurpose::ProductOperation,
            expected,
            self,
            entropy,
        )?;
        let revision = write.revision()?;
        store.commit(vec![write])?;
        Ok(revision)
    }

    fn consistent(&self) -> bool {
        match &self.state {
            ProductWorkflowState::CreateDomain(_) | ProductWorkflowState::CreateSpace(_) => true,
            ProductWorkflowState::MoveEntry(state) => {
                !state.source_basis.parents.as_slice().is_empty()
                    && !state.source_basis.observed.as_slice().is_empty()
                    && state
                        .requested_name
                        .as_ref()
                        .is_none_or(|name| name == &state.resolved_name)
                    && state.created_entry.is_some() == state.create_fact.is_some()
                    && (state.remove_fact.is_none() || state.create_fact.is_some())
            }
            ProductWorkflowState::ShareFile(state) => {
                state
                    .requested_version
                    .is_none_or(|version| version == state.source_version)
                    && !state.recipients.values().any(|role| *role == Role::Owner)
                    && state
                        .recipients
                        .keys()
                        .filter(|user| **user != self.subject.user)
                        .all(|user| state.member_nonces.contains_key(user))
                    && state.member_nonces.keys().all(|user| {
                        *user != self.subject.user && state.recipients.contains_key(user)
                    })
                    && (state.mounted_entry.is_none() || state.mount_in.is_some())
                    && (!state.completed
                        || (state.completed_version.is_some()
                            && (state.mount_in.is_none() || state.mounted_entry.is_some())))
            }
        }
    }
}

fn encode_map<K: WireValue, V: WireValue>(map: &BTreeMap<K, V>, encoder: &mut Encoder) {
    encoder.array(map.len() as u64);
    for (key, value) in map {
        encoder.array(2);
        key.encode(encoder);
        value.encode(encoder);
    }
}

fn decode_map<K: WireValue + Ord, V: WireValue>(
    decoder: &mut Decoder<'_>,
) -> Result<BTreeMap<K, V>, DecodeError> {
    let mut map = BTreeMap::new();
    for _ in 0..decoder.array_len()? {
        decoder.array(2)?;
        let key = K::decode(decoder)?;
        if map.last_key_value().is_some_and(|(last, _)| *last >= key) {
            return Err(DecodeError::NonCanonical);
        }
        map.insert(key, V::decode(decoder)?);
    }
    Ok(map)
}

impl WireValue for ProductWorkflowState {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::CreateDomain(state) => {
                encoder.array(if state.visibility == DomainVisibility::PublicRead {
                    7
                } else {
                    6
                });
                encoder.unsigned(0);
                state.domain.encode(encoder);
                state.profile.encode(encoder);
                state.domain_nonce.encode(encoder);
                state.rotate_nonce.encode(encoder);
                encoder.boolean(state.completed);
                if state.visibility == DomainVisibility::PublicRead {
                    state.visibility.encode(encoder);
                }
            }
            Self::CreateSpace(state) => {
                encoder.array(if state.visibility == DomainVisibility::PublicRead {
                    9
                } else {
                    8
                });
                encoder.unsigned(1);
                state.space.encode(encoder);
                state.profile.encode(encoder);
                state.name.encode(encoder);
                state.domain_nonce.encode(encoder);
                state.rotate_nonce.encode(encoder);
                state.seal_nonce.encode(encoder);
                encoder.boolean(state.completed);
                if state.visibility == DomainVisibility::PublicRead {
                    state.visibility.encode(encoder);
                }
            }
            Self::MoveEntry(state) => {
                encoder.array(11);
                encoder.unsigned(2);
                state.source_directory.encode(encoder);
                state.entry.encode(encoder);
                state.destination_directory.encode(encoder);
                match &state.requested_name {
                    Some(name) => name.encode(encoder),
                    None => encoder.null(),
                }
                state.resolved_name.encode(encoder);
                state.target.encode(encoder);
                state.source_basis.encode(encoder);
                match state.created_entry {
                    Some(id) => id.encode(encoder),
                    None => encoder.null(),
                }
                match state.create_fact {
                    Some(id) => id.encode(encoder),
                    None => encoder.null(),
                }
                match state.remove_fact {
                    Some(id) => id.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::ShareFile(state) => {
                encoder.array(16);
                encoder.unsigned(3);
                state.source.encode(encoder);
                match state.requested_version {
                    Some(version) => version.encode(encoder),
                    None => encoder.null(),
                }
                state.source_version.encode(encoder);
                state.new_domain.encode(encoder);
                state.new_resource.encode(encoder);
                state.profile.encode(encoder);
                encode_map(&state.recipients, encoder);
                match &state.mount_in {
                    Some((dir, name)) => {
                        encoder.array(2);
                        dir.encode(encoder);
                        name.encode(encoder);
                    }
                    None => encoder.null(),
                }
                state.domain_nonce.encode(encoder);
                encode_map(&state.member_nonces, encoder);
                state.rotate_nonce.encode(encoder);
                state.seal_nonce.encode(encoder);
                match state.completed_version {
                    Some(version) => version.encode(encoder),
                    None => encoder.null(),
                }
                match state.mounted_entry {
                    Some((entry, fact)) => {
                        encoder.array(2);
                        entry.encode(encoder);
                        fact.encode(encoder);
                    }
                    None => encoder.null(),
                }
                encoder.boolean(state.completed);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (6 | 7, 0) => {
                let domain = AccessDomainId::decode(decoder)?;
                let profile = ProtocolProfileId::decode(decoder)?;
                let domain_nonce = IntentNonce::decode(decoder)?;
                let rotate_nonce = IntentNonce::decode(decoder)?;
                let completed = decoder.boolean()?;
                let visibility = if fields == 7 {
                    let v = DomainVisibility::decode(decoder)?;
                    if v != DomainVisibility::PublicRead {
                        return Err(DecodeError::NonCanonical);
                    }
                    v
                } else {
                    DomainVisibility::PrivateEncrypted
                };
                Ok(Self::CreateDomain(CreateDomainWorkflow {
                    domain,
                    profile,
                    visibility,
                    domain_nonce,
                    rotate_nonce,
                    completed,
                }))
            }
            (8 | 9, 1) => {
                let space = SpaceId::decode(decoder)?;
                let profile = ProtocolProfileId::decode(decoder)?;
                let name = EntryName::decode(decoder)?;
                let domain_nonce = IntentNonce::decode(decoder)?;
                let rotate_nonce = IntentNonce::decode(decoder)?;
                let seal_nonce = IntentNonce::decode(decoder)?;
                let completed = decoder.boolean()?;
                let visibility = if fields == 9 {
                    let v = DomainVisibility::decode(decoder)?;
                    if v != DomainVisibility::PublicRead {
                        return Err(DecodeError::NonCanonical);
                    }
                    v
                } else {
                    DomainVisibility::PrivateEncrypted
                };
                Ok(Self::CreateSpace(CreateSpaceWorkflow {
                    space,
                    profile,
                    visibility,
                    name,
                    domain_nonce,
                    rotate_nonce,
                    seal_nonce,
                    completed,
                }))
            }
            (11, 2) => Ok(Self::MoveEntry(Box::new(MoveEntryWorkflow {
                source_directory: ResourceRef::decode(decoder)?,
                entry: EntryId::decode(decoder)?,
                destination_directory: ResourceRef::decode(decoder)?,
                requested_name: decoder.optional()?,
                resolved_name: EntryName::decode(decoder)?,
                target: ResourceRef::decode(decoder)?,
                source_basis: DirectoryEditBasis::decode(decoder)?,
                created_entry: decoder.optional()?,
                create_fact: decoder.optional()?,
                remove_fact: decoder.optional()?,
            }))),
            (16, 3) => {
                let source = ResourceRef::decode(decoder)?;
                let requested_version = decoder.optional()?;
                let source_version = FileVersionId::decode(decoder)?;
                let new_domain = AccessDomainId::decode(decoder)?;
                let new_resource = ResourceId::decode(decoder)?;
                let profile = ProtocolProfileId::decode(decoder)?;
                let recipients = decode_map(decoder)?;
                let mount_in = decoder.optional::<WireMountTarget>()?.map(|m| (m.0, m.1));
                let domain_nonce = IntentNonce::decode(decoder)?;
                let member_nonces = decode_map(decoder)?;
                let rotate_nonce = IntentNonce::decode(decoder)?;
                let seal_nonce = IntentNonce::decode(decoder)?;
                let completed_version = decoder.optional()?;
                let mounted_entry = decoder.optional::<WireMountedEntry>()?.map(|m| (m.0, m.1));
                let completed = decoder.boolean()?;
                Ok(Self::ShareFile(Box::new(ShareFileWorkflow {
                    source,
                    requested_version,
                    source_version,
                    new_domain,
                    new_resource,
                    profile,
                    recipients,
                    mount_in,
                    domain_nonce,
                    member_nonces,
                    rotate_nonce,
                    seal_nonce,
                    completed_version,
                    mounted_entry,
                    completed,
                })))
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for ProductOperation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        self.id.encode(encoder);
        self.state.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let operation = Self {
            subject: Subject::decode(decoder)?,
            id: OperationId::decode(decoder)?,
            state: ProductWorkflowState::decode(decoder)?,
        };
        if !operation.consistent() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(operation)
    }
}

struct WireMountTarget(ResourceRef, EntryName);

impl WireValue for WireMountTarget {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.0.encode(encoder);
        self.1.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self(
            ResourceRef::decode(decoder)?,
            EntryName::decode(decoder)?,
        ))
    }
}

struct WireMountedEntry(EntryId, FactId);

impl WireValue for WireMountedEntry {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.0.encode(encoder);
        self.1.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self(EntryId::decode(decoder)?, FactId::decode(decoder)?))
    }
}
