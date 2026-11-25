use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::RecordRevision;
use protocol_types::{
    AccessDomainId, CanonicalSet, LocalRecordId, ObjectId, ResourceKind, RetentionRootId,
};
use replica_kernel::files::{LogFact, OpenedResourceFact, ResourceMetadata, SignedResourceFact};
use replica_kernel::repository::{RecordWrite, Repository};
use replica_kernel::retention::{
    ObjectDescriptor, ProtectionReason, ProtectionRoot, Retention, RetentionTransition,
};
use replica_kernel::{ControlCheckpoint, ControlTransition, Kernel};
use zeroize::Zeroizing;

use crate::IntentError;
use crate::PrivateKeyBinding;
use crate::control_work::{DomainControlWorkIndex, PreparedDomainControl};
use crate::custody::{CustodyEvent, CustodyIndex};
use crate::domain_index::DomainIndexObservation;
use crate::editing::EditBinding;
use crate::fetch::FetchBinding;
use crate::import::ImportBinding;
use crate::invitation::{InvitationEvent, InvitationIndex};
use crate::key_shards::InstalledKeyShardIndex;
use crate::onboarding::{UserSetupEvent, UserSetupState};
use crate::outbox::{ManagementOutboxIndex, OutboxEvent};
use crate::pairing::{PairingEvent, PairingIndex};
use crate::protection::{FileProtectionEvent, ProtectionIndex, RecoveryTargetEvent};
use crate::seal_cache::{CachedResourceSealProof, ResourceSealProofIndex};
use crate::secrets::{
    HistoricalPhaseSecretObservation, PhaseMaterialObservation, PhaseSecretObservation,
};
use crate::store::EncryptedStore;
use crate::work::{WorkBinding, WorkIndex};
use crate::write_grants::{WriteResourceGrantEvent, WriteResourceGrantIndex};

pub(crate) const FRONTIER_LOCATOR: &[u8] = b"session-frontier-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionCheckpoint {
    pub control: ObjectId,
    pub facts: u64,
    pub retention: u64,
}

impl Default for SessionCheckpoint {
    fn default() -> Self {
        Self {
            control: ObjectId::for_stored_object(
                &ControlCheckpoint::default().to_canonical_bytes(),
            ),
            facts: 0,
            retention: 0,
        }
    }
}

impl SessionCheckpoint {
    pub fn of(kernel: &Kernel, retention: u64) -> Self {
        Self {
            control: kernel.control_checkpoint_digest(),
            facts: kernel.retained_fact_count(),
            retention,
        }
    }
}

impl WireValue for SessionCheckpoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        self.control.encode(encoder);
        encoder.unsigned(self.facts);
        encoder.unsigned(self.retention);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        Ok(Self {
            control: ObjectId::decode(decoder)?,
            facts: decoder.unsigned()?,
            retention: decoder.unsigned()?,
        })
    }
}

/// One local observation sequence for control and resource validation. It is
/// neither a network ordering rule nor a second source of authorization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum SessionEvent {
    Control(ControlTransition),
    Admit(Arc<SignedResourceFact>),
    RetainHistory(Arc<SignedResourceFact>),
    Retention(RetentionTransition),
    StageObjectWork(WorkBinding),
    PublishObjectWork(WorkBinding),
    FileImport(ImportBinding),
    FileEdit(EditBinding),
    CachePhaseSecret(PhaseSecretObservation),
    CacheDomainIndex(DomainIndexObservation),
    CachePrivateKey(PrivateKeyBinding),
    PrepareFileCandidate(Arc<SignedResourceFact>),
    UserSetup(UserSetupEvent),
    PrepareDomainControl(Arc<PreparedDomainControl>),
    CacheHistoricalPhaseSecret(HistoricalPhaseSecretObservation),
    FileFetch(FetchBinding),
    CachePhaseMaterial(PhaseMaterialObservation),
    RecoveryTarget(RecoveryTargetEvent),
    FileProtection(FileProtectionEvent),
    Custody(CustodyEvent),
    ManagementOutbox(OutboxEvent),
    Pairing(PairingEvent),
    Invitation(InvitationEvent),
    CacheResourceSealProof(Box<CachedResourceSealProof>),
    InstallKeyShard {
        domain: AccessDomainId,
        distribution: ObjectId,
        shard_index: u32,
    },
    WriteResourceGrant(WriteResourceGrantEvent),
    CommitBundle {
        objects: Vec<ObjectDescriptor>,
        admitted: Vec<Arc<SignedResourceFact>>,
    },
    RetainReplicaBatch(Vec<Arc<SignedResourceFact>>),
}

impl SessionEvent {
    pub fn has_retention_effect(&self) -> bool {
        matches!(
            self,
            Self::Retention(_)
                | Self::StageObjectWork(_)
                | Self::FileProtection(FileProtectionEvent::Prepare(_))
                | Self::Custody(CustodyEvent::AcceptBundle(_))
        ) || matches!(
            self,
            Self::Admit(fact)
                if matches!(
                    fact.encrypted.header.context.kind,
                    ResourceKind::File | ResourceKind::AppendLog
                )
        ) || matches!(self, Self::FileEdit(binding) if binding.status.revision == RecordRevision::FIRST)
            || matches!(
                self,
                Self::CommitBundle { objects, admitted }
                    if !objects.is_empty()
                        || admitted.iter().any(|f| matches!(
                            f.encrypted.header.context.kind,
                            ResourceKind::File | ResourceKind::AppendLog
                        ))
            )
    }

    pub fn protect_original(
        fact: &OpenedResourceFact,
        retention: &mut Retention,
    ) -> Result<(), IntentError> {
        let root_id = match &fact.body().metadata {
            ResourceMetadata::File(version) => Some(version.content.root_id()),
            ResourceMetadata::AppendLog(LogFact::AppendSegment(segment)) => segment
                .body
                .external_content()
                .map(|content| content.root_id()),
            _ => None,
        };
        if let Some(root_id) = root_id {
            retention.protect(ProtectionRoot {
                id: RetentionRootId::for_original_fact(fact.id()),
                reason: ProtectionReason::LocalOriginal,
                objects: CanonicalSet::new(vec![root_id]),
            })?;
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn apply(
        &self,
        kernel: &mut Kernel,
        retention: &mut Retention,
        work: &mut WorkIndex,
        user_setup: &mut UserSetupState,
        control_work: &mut DomainControlWorkIndex,
        protection: &mut ProtectionIndex,
        custody: &mut CustodyIndex,
        outbox: &mut ManagementOutboxIndex,
        pairing: &mut PairingIndex,
        invitations: &mut InvitationIndex,
        seal_cache: &mut ResourceSealProofIndex,
        key_shards: &mut InstalledKeyShardIndex,
        write_grants: &mut WriteResourceGrantIndex,
        store: &EncryptedStore<impl Repository>,
    ) -> Result<(), IntentError> {
        let mut phase_cache = crate::facts::PhaseSecretCache::new();
        self.apply_cached(
            kernel,
            retention,
            work,
            user_setup,
            control_work,
            protection,
            custody,
            outbox,
            pairing,
            invitations,
            seal_cache,
            key_shards,
            write_grants,
            store,
            &mut phase_cache,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub(crate) fn apply_cached(
        &self,
        kernel: &mut Kernel,
        retention: &mut Retention,
        work: &mut WorkIndex,
        user_setup: &mut UserSetupState,
        control_work: &mut DomainControlWorkIndex,
        protection: &mut ProtectionIndex,
        custody: &mut CustodyIndex,
        outbox: &mut ManagementOutboxIndex,
        pairing: &mut PairingIndex,
        invitations: &mut InvitationIndex,
        seal_cache: &mut ResourceSealProofIndex,
        key_shards: &mut InstalledKeyShardIndex,
        write_grants: &mut WriteResourceGrantIndex,
        store: &EncryptedStore<impl Repository>,
        phase_cache: &mut crate::facts::PhaseSecretCache,
    ) -> Result<(), IntentError> {
        match self {
            Self::Control(transition) => {
                crate::facts::apply_control_cached(kernel, store, transition, phase_cache)?
            }
            Self::Admit(fact) => {
                let opened =
                    crate::facts::open_original_arc_cached(kernel, store, fact, phase_cache)?;
                kernel.replay_admission(&opened)?;
                Self::protect_original(&opened, retention)?;
            }
            Self::Retention(transition) => transition.apply(retention)?,
            Self::RetainHistory(fact) => {
                kernel.retain_history_candidate(&crate::facts::open_original_arc_cached(
                    kernel,
                    store,
                    fact,
                    phase_cache,
                )?)?;
            }
            Self::StageObjectWork(binding) => {
                if work.get(binding.subject, binding.id).is_some() {
                    return Err(IntentError::InvalidObjectWork);
                }
                retention.protect(binding.root())?;
                work.stage(binding)?;
            }
            Self::PublishObjectWork(binding) => {
                if retention.object_state(binding.object)
                    != replica_kernel::retention::ObjectState::Present
                    || !retention.is_protected(binding.object)
                {
                    return Err(IntentError::InvalidObjectWork);
                }
                work.complete(binding)?;
            }
            Self::FileImport(binding) => work.update_import(binding)?,
            Self::FileFetch(binding) => work.fetches.apply(binding)?,
            Self::FileEdit(binding) => {
                work.validate_edit(binding)?;
                if binding.status.revision == RecordRevision::FIRST {
                    retention.protect(binding.protection())?;
                }
                work.edits.record(binding.clone());
            }
            Self::CachePhaseSecret(observation) => {
                kernel
                    .check_phase_material_observation(observation.subject, &observation.binding)?;
            }
            Self::CachePhaseMaterial(observation) => kernel.check_phase_material_observation_at(
                observation.subject,
                observation.policy,
                &observation.binding,
            )?,
            Self::CacheHistoricalPhaseSecret(observation) => kernel
                .check_historical_phase_secret_observation(
                    observation.subject,
                    observation.grant,
                    &observation.binding,
                )?,
            Self::CacheDomainIndex(observation) => {
                kernel.check_domain_index_observation(
                    observation.subject,
                    &observation.binding,
                    &observation.source,
                )?;
            }
            Self::CachePrivateKey(binding) => {
                kernel.check_private_key_observation(binding.subject, binding.key)?
            }
            Self::PrepareFileCandidate(fact) => kernel.replay_file_preparation(
                &crate::facts::open_original_arc_cached(kernel, store, fact, phase_cache)?,
            )?,
            Self::UserSetup(event) => user_setup.apply(*event, kernel)?,
            Self::PrepareDomainControl(preparation) => {
                control_work.record(preparation, kernel)?;
            }
            Self::RecoveryTarget(event) => {
                protection.apply_target_event(event, kernel)?;
            }
            Self::FileProtection(event) => {
                if let FileProtectionEvent::Prepare(binding) = event {
                    protection.check_prepare(binding, kernel)?;
                    retention.protect(binding.protection_root())?;
                    protection.record_prepared((**binding).clone());
                } else {
                    protection.apply_protection_event(event, kernel, store.store_id())?;
                }
            }
            Self::Custody(event) => {
                if let CustodyEvent::AcceptBundle(binding) = event {
                    custody.check_accept_bundle(binding, kernel)?;
                    retention.protect(binding.protection_root())?;
                    custody.record_accepted_bundle((**binding).clone());
                } else {
                    custody.apply_non_retention_event(event, kernel, store.store_id())?;
                }
            }
            Self::ManagementOutbox(event) => outbox.apply(event, kernel)?,
            Self::Pairing(event) => pairing.apply(event, kernel)?,
            Self::Invitation(event) => invitations.apply(event, kernel)?,
            Self::CacheResourceSealProof(item) => seal_cache.apply(item, kernel)?,
            Self::InstallKeyShard {
                domain,
                distribution,
                shard_index,
            } => {
                let proof = crate::key_shards::load_proof_for_shard(
                    store,
                    *distribution,
                    *shard_index,
                    &mut || Ok(()),
                )?
                .ok_or(IntentError::InvalidSessionState)?;
                kernel.install_key_shard_proof(*domain, *distribution, &proof)?;
                key_shards.record(*domain, *distribution, *shard_index);
            }
            Self::WriteResourceGrant(event) => write_grants.apply(event, kernel)?,
            Self::CommitBundle { objects, admitted } => {
                for descriptor in objects {
                    retention.record_descriptor(descriptor)?;
                }
                for fact in admitted {
                    let opened =
                        crate::facts::open_original_arc_cached(kernel, store, fact, phase_cache)?;
                    kernel.replay_admission(&opened)?;
                    Self::protect_original(&opened, retention)?;
                }
            }
            Self::RetainReplicaBatch(facts) => {
                for fact in facts {
                    let opened =
                        crate::facts::open_original_arc_cached(kernel, store, fact, phase_cache)?;
                    kernel.retain_history_candidate(&opened)?;
                }
            }
        }
        Ok(())
    }
}

impl WireValue for SessionEvent {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::Control(transition) => {
                encoder.unsigned(0);
                transition.encode(encoder);
            }
            Self::Admit(fact) => {
                encoder.unsigned(1);
                fact.encode(encoder);
            }
            Self::Retention(transition) => {
                encoder.unsigned(3);
                transition.encode(encoder);
            }
            Self::RetainHistory(fact) => {
                encoder.unsigned(2);
                fact.encode(encoder);
            }
            Self::StageObjectWork(binding) => {
                encoder.unsigned(4);
                binding.encode(encoder);
            }
            Self::PublishObjectWork(binding) => {
                encoder.unsigned(5);
                binding.encode(encoder);
            }
            Self::FileImport(binding) => {
                encoder.unsigned(6);
                binding.encode(encoder);
            }
            Self::FileEdit(binding) => {
                encoder.unsigned(7);
                binding.encode(encoder);
            }
            Self::CachePhaseSecret(observation) => {
                encoder.unsigned(8);
                observation.encode(encoder);
            }
            Self::CacheDomainIndex(observation) => {
                encoder.unsigned(9);
                observation.encode(encoder);
            }
            Self::CachePrivateKey(binding) => {
                encoder.unsigned(10);
                binding.encode(encoder);
            }
            Self::PrepareFileCandidate(fact) => {
                encoder.unsigned(11);
                fact.encode(encoder);
            }
            Self::UserSetup(event) => {
                encoder.unsigned(12);
                event.encode(encoder);
            }
            Self::PrepareDomainControl(preparation) => {
                encoder.unsigned(13);
                preparation.encode(encoder);
            }
            Self::CacheHistoricalPhaseSecret(observation) => {
                encoder.unsigned(14);
                observation.encode(encoder);
            }
            Self::FileFetch(binding) => {
                encoder.unsigned(15);
                binding.encode(encoder);
            }
            Self::CachePhaseMaterial(observation) => {
                encoder.unsigned(16);
                observation.encode(encoder);
            }
            Self::RecoveryTarget(event) => {
                encoder.unsigned(17);
                event.encode(encoder);
            }
            Self::FileProtection(event) => {
                encoder.unsigned(18);
                event.encode(encoder);
            }
            Self::Custody(event) => {
                encoder.unsigned(19);
                event.encode(encoder);
            }
            Self::ManagementOutbox(event) => {
                encoder.unsigned(20);
                event.encode(encoder);
            }
            Self::Pairing(event) => {
                encoder.unsigned(21);
                event.encode(encoder);
            }
            Self::Invitation(event) => {
                encoder.unsigned(22);
                event.encode(encoder);
            }
            Self::CacheResourceSealProof(item) => {
                encoder.unsigned(23);
                item.encode(encoder);
            }
            Self::InstallKeyShard {
                domain,
                distribution,
                shard_index,
            } => {
                encoder.unsigned(24);
                encoder.array(3);
                domain.encode(encoder);
                distribution.encode(encoder);
                encoder.unsigned(u64::from(*shard_index));
            }
            Self::WriteResourceGrant(event) => {
                encoder.unsigned(25);
                event.encode(encoder);
            }
            Self::CommitBundle { objects, admitted } => {
                encoder.unsigned(26);
                encoder.array(2);
                encoder.array(objects.len() as u64);
                for descriptor in objects {
                    descriptor.encode(encoder);
                }
                encoder.array(admitted.len() as u64);
                for fact in admitted {
                    fact.encode(encoder);
                }
            }
            Self::RetainReplicaBatch(facts) => {
                encoder.unsigned(27);
                encoder.array(facts.len() as u64);
                for fact in facts {
                    fact.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Control(ControlTransition::decode(decoder)?)),
            1 => Ok(Self::Admit(Arc::new(SignedResourceFact::decode(decoder)?))),
            2 => Ok(Self::RetainHistory(Arc::new(SignedResourceFact::decode(
                decoder,
            )?))),
            3 => Ok(Self::Retention(RetentionTransition::decode(decoder)?)),
            4 => Ok(Self::StageObjectWork(WorkBinding::decode(decoder)?)),
            5 => Ok(Self::PublishObjectWork(WorkBinding::decode(decoder)?)),
            6 => Ok(Self::FileImport(ImportBinding::decode(decoder)?)),
            7 => Ok(Self::FileEdit(EditBinding::decode(decoder)?)),
            8 => Ok(Self::CachePhaseSecret(PhaseSecretObservation::decode(
                decoder,
            )?)),
            9 => Ok(Self::CacheDomainIndex(DomainIndexObservation::decode(
                decoder,
            )?)),
            10 => Ok(Self::CachePrivateKey(PrivateKeyBinding::decode(decoder)?)),
            11 => Ok(Self::PrepareFileCandidate(Arc::new(
                SignedResourceFact::decode(decoder)?,
            ))),
            12 => Ok(Self::UserSetup(UserSetupEvent::decode(decoder)?)),
            13 => Ok(Self::PrepareDomainControl(Arc::new(
                PreparedDomainControl::decode(decoder)?,
            ))),
            14 => Ok(Self::CacheHistoricalPhaseSecret(
                HistoricalPhaseSecretObservation::decode(decoder)?,
            )),
            15 => Ok(Self::FileFetch(FetchBinding::decode(decoder)?)),
            16 => Ok(Self::CachePhaseMaterial(PhaseMaterialObservation::decode(
                decoder,
            )?)),
            17 => Ok(Self::RecoveryTarget(RecoveryTargetEvent::decode(decoder)?)),
            18 => Ok(Self::FileProtection(FileProtectionEvent::decode(decoder)?)),
            19 => Ok(Self::Custody(CustodyEvent::decode(decoder)?)),
            20 => Ok(Self::ManagementOutbox(OutboxEvent::decode(decoder)?)),
            21 => Ok(Self::Pairing(PairingEvent::decode(decoder)?)),
            22 => Ok(Self::Invitation(InvitationEvent::decode(decoder)?)),
            23 => Ok(Self::CacheResourceSealProof(Box::new(
                CachedResourceSealProof::decode(decoder)?,
            ))),
            24 => {
                decoder.array(3)?;
                let domain = AccessDomainId::decode(decoder)?;
                let distribution = ObjectId::decode(decoder)?;
                let shard_index =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::IntegerOverflow)?;
                Ok(Self::InstallKeyShard {
                    domain,
                    distribution,
                    shard_index,
                })
            }
            25 => Ok(Self::WriteResourceGrant(WriteResourceGrantEvent::decode(
                decoder,
            )?)),
            26 => {
                decoder.array(2)?;
                let objects = decoder.decode_vec(ObjectDescriptor::decode)?;
                let admitted = decoder
                    .decode_vec(|decoder| Ok(Arc::new(SignedResourceFact::decode(decoder)?)))?;
                if objects.is_empty() && admitted.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::CommitBundle { objects, admitted })
            }
            27 => {
                let facts = decoder
                    .decode_vec(|decoder| Ok(Arc::new(SignedResourceFact::decode(decoder)?)))?;
                if facts.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::RetainReplicaBatch(facts))
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct SessionFrontier {
    pub count: u64,
    pub tail: Option<ObjectId>,
    pub checkpoint: SessionCheckpoint,
}

impl WireValue for SessionFrontier {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.unsigned(self.count);
        match self.tail {
            Some(id) => id.encode(encoder),
            None => encoder.null(),
        }
        self.checkpoint.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let value = Self {
            count: decoder.unsigned()?,
            tail: decoder.optional()?,
            checkpoint: SessionCheckpoint::decode(decoder)?,
        };
        if (value.count == 0) != value.tail.is_none() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(value)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SessionEntry {
    pub previous: Option<ObjectId>,
    pub event: SessionEvent,
    pub effects: BTreeMap<LocalRecordId, (RecordRevision, ObjectId)>,
}

impl SessionEntry {
    pub fn new(
        previous: Option<ObjectId>,
        event: SessionEvent,
        writes: &[RecordWrite],
    ) -> Result<Self, IntentError> {
        let mut effects = BTreeMap::new();
        for write in writes {
            if effects
                .insert(
                    write.key,
                    (
                        write.revision()?,
                        ObjectId::for_stored_object(&write.value.to_canonical_bytes()),
                    ),
                )
                .is_some()
            {
                return Err(IntentError::InvalidSessionState);
            }
        }
        Ok(Self {
            previous,
            event,
            effects,
        })
    }

    pub fn id(&self) -> ObjectId {
        let bytes = Zeroizing::new(self.to_canonical_bytes());
        ObjectId::for_stored_object(&bytes)
    }
}

impl WireValue for SessionEntry {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        match self.previous {
            Some(id) => id.encode(encoder),
            None => encoder.null(),
        }
        self.event.encode(encoder);
        encoder.array(self.effects.len() as u64);
        for (key, (revision, fingerprint)) in &self.effects {
            encoder.array(3);
            key.encode(encoder);
            revision.encode(encoder);
            fingerprint.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let previous = decoder.optional()?;
        let event = SessionEvent::decode(decoder)?;
        let mut effects = BTreeMap::new();
        for _ in 0..decoder.array_len()? {
            decoder.array(3)?;
            let key = LocalRecordId::decode(decoder)?;
            if effects
                .last_key_value()
                .is_some_and(|(last, _)| *last >= key)
            {
                return Err(DecodeError::NonCanonical);
            }
            effects.insert(
                key,
                (RecordRevision::decode(decoder)?, ObjectId::decode(decoder)?),
            );
        }
        Ok(Self {
            previous,
            event,
            effects,
        })
    }
}

pub(crate) fn check_frontier(
    kernel: &Kernel,
    frontier: &SessionFrontier,
    retention_events: u64,
) -> Result<(), IntentError> {
    if SessionCheckpoint::of(kernel, retention_events) != frontier.checkpoint {
        return Err(IntentError::InvalidSessionState);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn empty_commit_bundle_is_rejected_by_decoder() {
        let empty = SessionEvent::CommitBundle {
            objects: Vec::new(),
            admitted: Vec::new(),
        };
        let encoded = empty.to_canonical_bytes();
        assert_eq!(
            SessionEvent::from_canonical_bytes(&encoded),
            Err(DecodeError::InvalidValue)
        );
    }
}
