use std::collections::{BTreeMap, BTreeSet};

use protocol_crypto::EntropySource;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::LocalRecordPurpose;
use protocol_types::{AccessDomainId, InvitationId, LocalRecordId, ResourceId, UserId};
use replica_kernel::repository::{RecordWrite, Repository};
use replica_kernel::{Kernel, SignedGrantV1, Subject};

use crate::IntentError;
use crate::store::EncryptedStore;

const WRITE_GRANT_PREFIX: &[u8] = b"write-resource-grant/";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WriteResourceGrantSummary {
    pub grant_id: InvitationId,
    pub domain: AccessDomainId,
    pub resource: ResourceId,
    pub issuer: Subject,
    pub grantee: UserId,
    pub expires_at_unix_secs: Option<u64>,
    pub revoked: bool,
    pub expired: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StoredWriteResourceGrant {
    pub grant: SignedGrantV1,
}

impl StoredWriteResourceGrant {
    pub fn locator(grant_id: InvitationId) -> Vec<u8> {
        let mut out = Vec::with_capacity(WRITE_GRANT_PREFIX.len() + 32);
        out.extend_from_slice(WRITE_GRANT_PREFIX);
        out.extend_from_slice(grant_id.as_bytes());
        out
    }

    pub fn key(
        store: &EncryptedStore<impl Repository>,
        grant_id: InvitationId,
    ) -> Result<LocalRecordId, IntentError> {
        store.record_key(
            LocalRecordPurpose::WriteResourceGrant,
            &Self::locator(grant_id),
        )
    }

    pub fn save_write(
        &self,
        store: &EncryptedStore<impl Repository>,
        entropy: &mut impl EntropySource,
    ) -> Result<RecordWrite, IntentError> {
        let key = Self::key(store, self.grant.grant_id)?;
        store.prepare_write(
            key,
            LocalRecordPurpose::WriteResourceGrant,
            None,
            self,
            entropy,
        )
    }

    pub fn load(
        store: &EncryptedStore<impl Repository>,
        grant_id: InvitationId,
    ) -> Result<Option<Self>, IntentError> {
        let key = Self::key(store, grant_id)?;
        Ok(store
            .read::<Self>(key, LocalRecordPurpose::WriteResourceGrant)?
            .map(|(value, _)| value))
    }
}

impl WireValue for StoredWriteResourceGrant {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        self.grant.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let grant = SignedGrantV1::decode(decoder)?;
        if grant.write_resource().is_none() || grant.verify_signature().is_err() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self { grant })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum WriteResourceGrantEvent {
    Store {
        grant_id: InvitationId,
        domain: AccessDomainId,
        resource: ResourceId,
        grantee: UserId,
    },
    Remove {
        grant_id: InvitationId,
    },
}

impl WireValue for WriteResourceGrantEvent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Store {
                grant_id,
                domain,
                resource,
                grantee,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                grant_id.encode(encoder);
                domain.encode(encoder);
                resource.encode(encoder);
                grantee.encode(encoder);
            }
            Self::Remove { grant_id } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                grant_id.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (6, 0) => Ok(Self::Store {
                grant_id: InvitationId::decode(decoder)?,
                domain: AccessDomainId::decode(decoder)?,
                resource: ResourceId::decode(decoder)?,
                grantee: UserId::decode(decoder)?,
            }),
            (3, 1) => Ok(Self::Remove {
                grant_id: InvitationId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct WriteResourceGrantIndex {
    by_target: BTreeMap<(AccessDomainId, ResourceId, UserId), BTreeSet<InvitationId>>,
    by_id: BTreeMap<InvitationId, (AccessDomainId, ResourceId, UserId)>,
}

impl WriteResourceGrantIndex {
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    pub fn contains(&self, grant_id: InvitationId) -> bool {
        self.by_id.contains_key(&grant_id)
    }

    pub fn grant_ids_for(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        grantee: UserId,
    ) -> Vec<InvitationId> {
        self.by_target
            .get(&(domain, resource, grantee))
            .map(|ids| ids.iter().copied().collect())
            .unwrap_or_default()
    }

    pub fn grant_ids_for_domain(&self, domain: AccessDomainId) -> Vec<InvitationId> {
        self.by_id
            .iter()
            .filter_map(|(&grant_id, &(d, _, _))| (d == domain).then_some(grant_id))
            .collect()
    }

    pub fn apply(
        &mut self,
        event: &WriteResourceGrantEvent,
        kernel: &Kernel,
    ) -> Result<(), IntentError> {
        match event {
            WriteResourceGrantEvent::Store {
                grant_id,
                domain,
                resource,
                grantee,
            } => {
                if self.by_id.contains_key(grant_id) {
                    return Err(IntentError::InvitationConflict);
                }
                let _ = kernel.authority(*domain)?;
                self.by_id.insert(*grant_id, (*domain, *resource, *grantee));
                self.by_target
                    .entry((*domain, *resource, *grantee))
                    .or_default()
                    .insert(*grant_id);
            }
            WriteResourceGrantEvent::Remove { grant_id } => {
                let target = self
                    .by_id
                    .remove(grant_id)
                    .ok_or(IntentError::UnknownInvitation)?;
                if let Some(set) = self.by_target.get_mut(&target) {
                    set.remove(grant_id);
                    if set.is_empty() {
                        self.by_target.remove(&target);
                    }
                }
            }
        }
        Ok(())
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.array(self.by_id.len() as u64);
        for (grant_id, (domain, resource, grantee)) in &self.by_id {
            encoder.array(4);
            grant_id.encode(encoder);
            domain.encode(encoder);
            resource.encode(encoder);
            grantee.encode(encoder);
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let count = decoder.array_len()?;
        let mut by_id = BTreeMap::new();
        let mut by_target: BTreeMap<(AccessDomainId, ResourceId, UserId), BTreeSet<InvitationId>> =
            BTreeMap::new();
        let mut prev: Option<InvitationId> = None;
        for _ in 0..count {
            decoder.array(4)?;
            let grant_id = InvitationId::decode(decoder)?;
            if prev.is_some_and(|p| p >= grant_id) {
                return Err(DecodeError::NonCanonical);
            }
            prev = Some(grant_id);
            let domain = AccessDomainId::decode(decoder)?;
            let resource = ResourceId::decode(decoder)?;
            let grantee = UserId::decode(decoder)?;
            by_id.insert(grant_id, (domain, resource, grantee));
            by_target
                .entry((domain, resource, grantee))
                .or_default()
                .insert(grant_id);
        }
        Ok(Self { by_target, by_id })
    }
}
