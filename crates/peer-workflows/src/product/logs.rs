use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use protocol_crypto::EntropySource;
use protocol_types::blind_mailbox::{
    DomainDeltaCapsuleV1, MAX_BLIND_ENVELOPE_PAYLOAD_BYTES, MAX_CAPSULE_CONTROLS,
    MAX_CAPSULE_FACTS, MAX_CAPSULE_OBJECTS,
};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, EntryName, FactId, LogEventRoot,
    MAX_INLINE_LOG_SEGMENT_BYTES, MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES, ObjectId, OperationId,
    PayloadCompressionV1, ProtocolProfileId, ResourceId, ResourceKind, ResourceRef,
    ResourceWritePolicy, StorageEpoch, UserControlId,
};
use replica_kernel::files::{FileContentRef, LogBodyRef, LogFact, LogSegment, ResourceMetadata};
use replica_kernel::objects::{FileBodyClosureValidation, FileRangeReader};
use replica_kernel::repository::{InstallationRepository, ObjectRepository, Repository};
use replica_kernel::retention::{ObjectDescriptor, ObjectState};
use replica_kernel::{Caller, ControlTransition, RuleError, Subject};
use zeroize::Zeroizing;

use super::{Host, ProductError};
use crate::directories::DirectoryWriteIntent;
use crate::{ControlEvidence, ControlEvidenceKey, IntentError, ResourceSession};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogSegmentSummary {
    pub fact_id: FactId,
    pub author: Subject,
    pub parents: CanonicalSet<FactId>,
    pub storage_epoch: StorageEpoch,
    pub event_count: u32,
    pub event_root: LogEventRoot,
    pub compression: PayloadCompressionV1,
    pub is_inline: bool,
    pub byte_len: u64,
    pub body_available: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DomainDeltaCapsuleApplyReport {
    pub controls_applied: usize,
    pub facts_retained: usize,
    pub objects_cached: usize,
    pub deferred_controls: usize,
    pub deferred_facts: usize,
    pub missing_objects: Vec<ObjectId>,
}

pub(super) fn ensure_append_log_initialized<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    target: ResourceRef,
    profile: ProtocolProfileId,
    write_policy: ResourceWritePolicy,
    entropy: &mut impl EntropySource,
) -> Result<FactId, ProductError> {
    let proofs = session.cached_resource_seal_proofs(target)?;
    let (prepared, existing_genesis) = {
        let kernel = session.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        let read = kernel.open_read(caller, target.domain, target.resource, &proofs)?;
        match kernel.resource_kind(&read)? {
            Some(ResourceKind::AppendLog) => {
                let genesis = kernel
                    .log_history(&read)?
                    .genesis()
                    .ok_or(RuleError::InvalidResourceMetadata)?;
                (None, Some(genesis))
            }
            Some(_) => return Err(RuleError::WrongResourceKind.into()),
            None => {
                let write_grant = session
                    .resolve_needed_write_grant(caller, target)?
                    .map(Box::new);
                let plan = kernel.plan_log_initialize_with_grant(
                    caller,
                    target,
                    profile,
                    write_policy,
                    write_grant,
                )?;
                let phase_handle = kernel.open_phase_secret_handle(caller, target.domain)?;
                let phase_secret = session.load_phase_secret(caller, &phase_handle)?;
                let signer = session.local_device_key(subject)?;
                let prepared = kernel.prepare_log_plan_admission(
                    caller,
                    &plan,
                    &phase_secret,
                    &signer,
                    entropy,
                )?;
                (Some(prepared), None)
            }
        }
    };
    match (prepared, existing_genesis) {
        (Some(prepared), _) => Ok(session.commit_admission(prepared, entropy)?),
        (None, Some(genesis)) => Ok(genesis),
        (None, None) => Err(ProductError::Intent(IntentError::InvalidSessionState)),
    }
}

fn collect_directory_fact_ids_postorder(
    kernel: &replica_kernel::Kernel,
    read: &replica_kernel::ReadHandle,
    tips: &[FactId],
) -> Result<Vec<FactId>, ProductError> {
    let mut visited = BTreeSet::new();
    let mut ordered = Vec::new();
    let mut stack: Vec<(FactId, bool)> = tips.iter().rev().map(|&id| (id, false)).collect();
    while let Some((id, expanded)) = stack.pop() {
        if expanded {
            ordered.push(id);
            continue;
        }
        if !visited.insert(id) {
            continue;
        }
        let fact = kernel.read_fact(read, id)?;
        stack.push((id, true));
        for &parent in fact.body().parents.as_slice().iter().rev() {
            if !visited.contains(&parent) {
                stack.push((parent, false));
            }
        }
    }
    Ok(ordered)
}

fn external_content_from_metadata(metadata: &ResourceMetadata) -> Option<&FileContentRef> {
    match metadata {
        ResourceMetadata::File(version) => Some(&version.content),
        ResourceMetadata::AppendLog(LogFact::AppendSegment(segment)) => {
            segment.body.external_content()
        }
        ResourceMetadata::Directory(_)
        | ResourceMetadata::AppendLog(LogFact::Initialize { .. }) => None,
    }
}

fn control_already_applied(
    kernel: &replica_kernel::Kernel,
    target_domain: AccessDomainId,
    evidence: &ControlEvidence,
) -> bool {
    match evidence {
        ControlEvidence::UserGenesis(genesis) => kernel
            .identity(genesis.user)
            .is_ok_and(|id| id.has_control(genesis.id())),
        ControlEvidence::UserControl(record) => {
            let ControlScope::User(user) = record.request.body.scope else {
                return false;
            };
            kernel
                .identity(user)
                .is_ok_and(|id| id.has_control(UserControlId::from_object_id(record.object_id())))
        }
        ControlEvidence::UserRecovery(recovery) => kernel
            .identity(recovery.user)
            .is_ok_and(|id| id.has_control(recovery.id())),
        ControlEvidence::DomainGenesis(genesis) => kernel
            .authority(target_domain)
            .is_ok_and(|auth| auth.has_control(genesis.id())),
        ControlEvidence::DomainControl(record) => {
            kernel.authority(target_domain).is_ok_and(|auth| {
                auth.has_control(DomainControlId::from_object_id(record.object_id()))
            })
        }
        ControlEvidence::DomainRecovery(recovery) => kernel
            .authority(target_domain)
            .is_ok_and(|auth| auth.has_control(recovery.id())),
    }
}

fn control_to_transition(
    expected_identity_profile: protocol_types::IdentityProfileId,
    evidence: &ControlEvidence,
) -> Result<ControlTransition, RuleError> {
    Ok(match evidence {
        ControlEvidence::UserGenesis(genesis) => ControlTransition::InitializeUser {
            genesis: genesis.clone(),
            expected_user: genesis.user,
            expected_profile: expected_identity_profile,
        },
        ControlEvidence::UserControl(record) => ControlTransition::ObserveUser(record.clone()),
        ControlEvidence::UserRecovery(recovery) => ControlTransition::RecoverUser(recovery.clone()),
        ControlEvidence::DomainGenesis(genesis) => ControlTransition::CreateDomain(genesis.clone()),
        ControlEvidence::DomainControl(record) => ControlTransition::ObserveDomain(record.clone()),
        ControlEvidence::DomainRecovery(recovery) => {
            ControlTransition::RecoverDomain(recovery.clone())
        }
    })
}

fn is_deferrable_control_error(error: &IntentError) -> bool {
    matches!(
        error,
        IntentError::Rule(
            RuleError::MissingControl(_)
                | RuleError::NotAuthorized
                | RuleError::ClosedPhase
                | RuleError::WaitingSeal
                | RuleError::WaitingKeys
        )
    )
}

fn is_deferrable_fact_error(error: &IntentError) -> bool {
    matches!(
        error,
        IntentError::Rule(
            RuleError::MissingFact(_)
                | RuleError::MissingControl(_)
                | RuleError::MissingResource(_)
                | RuleError::ClosedPhase
                | RuleError::NotAuthorized
                | RuleError::WaitingSeal
                | RuleError::WaitingKeys
        ) | IntentError::UnknownPhaseSecret
    )
}

impl<R: InstallationRepository, O: ObjectRepository> Host<R, O> {
    pub fn create_append_log(
        &mut self,
        target: ResourceRef,
        profile: ProtocolProfileId,
        write_policy: ResourceWritePolicy,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            ensure_append_log_initialized(session, caller, target, profile, write_policy, entropy)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "mounted append-log creation keeps caller operation id, parent mount, resource id, profile, and write policy explicit"
    )]
    pub fn create_mounted_append_log(
        &mut self,
        operation: OperationId,
        parent_directory: ResourceRef,
        name: EntryName,
        log_resource: ResourceId,
        profile: ProtocolProfileId,
        write_policy: ResourceWritePolicy,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            if log_resource == parent_directory.resource {
                return Err(ProductError::InvalidInput);
            }
            let _parent_policy = super::directories::validate_writable_parent_directory(
                session,
                caller,
                parent_directory,
            )?;
            let target = ResourceRef {
                domain: parent_directory.domain,
                resource: log_resource,
            };
            let genesis = ensure_append_log_initialized(
                session,
                caller,
                target,
                profile,
                write_policy,
                entropy,
            )?;
            let _status = super::directories::execute_dir_with_grant(
                directories,
                session,
                caller,
                operation,
                DirectoryWriteIntent::CreateEntry {
                    directory: parent_directory,
                    name,
                    target,
                },
                entropy,
            )?;
            Ok(genesis)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "append_log_segment specifies target, profile, epoch, event summary, payload, extra causal parents, and entropy explicitly"
    )]
    pub fn append_log_segment(
        &mut self,
        target: ResourceRef,
        profile: ProtocolProfileId,
        storage_epoch: StorageEpoch,
        event_count: u32,
        event_root: LogEventRoot,
        payload: &[u8],
        extra_parents: &[FactId],
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, ProductError> {
        if payload.is_empty()
            || payload.len() > MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES
            || event_count == 0
        {
            return Err(ProductError::InvalidInput);
        }
        self.with_session_and_objects(|session, objects, caller| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            let (parents, genesis) = {
                let kernel = session.kernel()?;
                let subject = kernel.caller_subject(caller)?;
                let read = kernel.open_read(caller, target.domain, target.resource, &proofs)?;
                match kernel.resource_kind(&read)? {
                    Some(ResourceKind::AppendLog) => {}
                    Some(_) => return Err(RuleError::WrongResourceKind.into()),
                    None => return Err(ProductError::MissingEntry),
                }
                let genesis = kernel
                    .log_history(&read)?
                    .genesis()
                    .ok_or(RuleError::InvalidResourceMetadata)?;
                let tips = kernel.log_author_tips(&read, subject)?;
                (tips, genesis)
            };

            let mut parent_vec: Vec<FactId> = parents.as_slice().to_vec();
            parent_vec.extend_from_slice(extra_parents);
            if parent_vec.is_empty() {
                parent_vec.push(genesis);
            }
            let parents = CanonicalSet::new(parent_vec);

            let (compression, encoded) = protocol_crypto::compress_payload_selective(payload);
            let (body, sealed_objects) = {
                let compressed_guard;
                let stored: &[u8] = match encoded {
                    Cow::Borrowed(slice) => slice,
                    Cow::Owned(vec) => {
                        compressed_guard = Zeroizing::new(vec);
                        &compressed_guard
                    }
                };
                if stored.len() <= MAX_INLINE_LOG_SEGMENT_BYTES {
                    (LogBodyRef::Inline(stored.to_vec()), Vec::new())
                } else {
                    let index = {
                        let kernel = session.kernel()?;
                        let handle = kernel.open_domain_index_handle(caller, target.domain)?;
                        session.load_domain_index_key(caller, &handle)?
                    };
                    let (root, sealed_objects) = super::files::seal_whole_file_in_memory(
                        target.domain,
                        &index,
                        stored,
                        entropy,
                    )?;
                    let content = FileContentRef::new(Arc::new(root))?;
                    (LogBodyRef::External(content), sealed_objects)
                }
            };

            let segment = LogSegment {
                storage_epoch,
                event_count,
                event_root,
                compression,
                body,
            };

            let prepared = {
                let kernel = session.kernel()?;
                let subject = kernel.caller_subject(caller)?;
                let write_grant = session
                    .resolve_needed_write_grant(caller, target)?
                    .map(Box::new);
                let plan = kernel.plan_log_append_with_grant(
                    caller,
                    target,
                    profile,
                    parents,
                    segment,
                    write_grant,
                )?;
                let phase_handle = kernel.open_phase_secret_handle(caller, target.domain)?;
                let phase_secret = session.load_phase_secret(caller, &phase_handle)?;
                let signer = session.local_device_key(subject)?;
                kernel.prepare_log_plan_admission(caller, &plan, &phase_secret, &signer, entropy)?
            };

            if sealed_objects.is_empty() {
                Ok(session.commit_admission(prepared, entropy)?)
            } else {
                let object_refs: Vec<&CipherObjectV1> = sealed_objects.iter().collect();
                let ids = session.commit_bundle(
                    objects,
                    &object_refs,
                    vec![prepared],
                    Vec::new(),
                    entropy,
                )?;
                ids.into_iter()
                    .next()
                    .ok_or(ProductError::Intent(IntentError::InvalidSessionState))
            }
        })
    }

    pub fn list_log_segments(
        &mut self,
        target: ResourceRef,
    ) -> Result<Vec<LogSegmentSummary>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            let kernel = session.kernel()?;
            let retention = session.retention()?;
            let read = kernel.open_read(caller, target.domain, target.resource, &proofs)?;
            match kernel.resource_kind(&read)? {
                Some(ResourceKind::AppendLog) => {}
                Some(_) => return Err(RuleError::WrongResourceKind.into()),
                None => return Ok(Vec::new()),
            }
            let history = kernel.log_history(&read)?;
            let mut summaries = Vec::new();
            for &fact_id in history.segments() {
                let opened = kernel.read_fact(&read, fact_id)?;
                let body = opened.body();
                let ResourceMetadata::AppendLog(LogFact::AppendSegment(seg)) = &body.metadata
                else {
                    return Err(RuleError::InvalidResourceMetadata.into());
                };
                let (is_inline, byte_len, body_available) = match &seg.body {
                    LogBodyRef::Inline(bytes) => (true, bytes.len() as u64, true),
                    LogBodyRef::External(content) => (
                        false,
                        content.length(),
                        retention.has_complete_closure(content.root_id()),
                    ),
                };
                summaries.push(LogSegmentSummary {
                    fact_id,
                    author: body.author.subject,
                    parents: body.parents.clone(),
                    storage_epoch: seg.storage_epoch,
                    event_count: seg.event_count,
                    event_root: seg.event_root,
                    compression: seg.compression,
                    is_inline,
                    byte_len,
                    body_available,
                });
            }
            Ok(summaries)
        })
    }

    pub fn read_log_segment_bytes(
        &mut self,
        target: ResourceRef,
        fact_id: FactId,
    ) -> Result<Vec<u8>, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            let log_fact = {
                let kernel = session.kernel()?;
                let read = kernel.open_read(caller, target.domain, target.resource, &proofs)?;
                kernel.read_log_fact(&read, fact_id)?.clone()
            };
            let LogFact::AppendSegment(seg) = log_fact else {
                return Err(ProductError::InvalidInput);
            };
            let mut stored = Zeroizing::new(match &seg.body {
                LogBodyRef::Inline(bytes) => bytes.clone(),
                LogBodyRef::External(content) => {
                    if content.length() == 0
                        || content.length() > MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES as u64
                    {
                        return Err(RuleError::InvalidResourceMetadata.into());
                    }
                    if !session.retention()?.has_complete_closure(content.root_id()) {
                        return Err(IntentError::MissingFileObject(content.root_id()).into());
                    }
                    let index = {
                        let kernel = session.kernel()?;
                        let handle = kernel.open_domain_index_handle(caller, target.domain)?;
                        session.load_domain_index_key(caller, &handle)?
                    };
                    let mut reader = FileRangeReader::new(
                        content.clone().into_root(),
                        &index,
                        0..content.length(),
                    )?;
                    let mut out = Vec::new();
                    while let Some(binding) = reader.next_object() {
                        let obj = session.read_indexed_object(objects, binding.object_id)?;
                        if let Some(fragment) = reader.supply(&obj)? {
                            out.extend_from_slice(fragment.as_bytes());
                        }
                    }
                    reader.finish()?;
                    out
                }
            });
            match seg.compression {
                PayloadCompressionV1::None => {
                    if stored.is_empty() || stored.len() > MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES {
                        return Err(RuleError::InvalidResourceMetadata.into());
                    }
                    Ok(std::mem::take(&mut *stored))
                }
                PayloadCompressionV1::Zstd => {
                    let mut decompressed = protocol_crypto::decompress_payload_bounded(
                        seg.compression,
                        &stored,
                        MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES,
                    )?;
                    if decompressed.is_empty() {
                        return Err(RuleError::InvalidResourceMetadata.into());
                    }
                    Ok(std::mem::take(&mut *decompressed))
                }
            }
        })
    }

    pub fn build_domain_delta_capsule(
        &mut self,
        parent_space_domain: AccessDomainId,
        target_domain: AccessDomainId,
        fact_ids: &[FactId],
        max_wire_bytes: usize,
    ) -> Result<DomainDeltaCapsuleV1, ProductError> {
        let budget = max_wire_bytes.min(MAX_BLIND_ENVELOPE_PAYLOAD_BYTES);
        if budget == 0 {
            return Err(ProductError::InvalidInput);
        }
        self.with_session_and_objects(|session, objects, caller| {
            let (seeds, domain_resources) = {
                let kernel = session.kernel()?;
                let subject = kernel.caller_subject(caller)?;
                kernel
                    .authority(parent_space_domain)?
                    .can_read(subject.user)?;
                let target_auth = kernel.authority(target_domain)?;
                target_auth.can_read(subject.user)?;
                let seeds: Vec<ControlEvidenceKey> = target_auth
                    .heads()
                    .as_slice()
                    .iter()
                    .map(|&id| ControlEvidenceKey::Domain(target_domain, id))
                    .collect();
                let resources = kernel.domain_resources(caller, target_domain)?;
                (seeds, resources)
            };

            let controls = session
                .local_control_evidence_closure(seeds)?
                .unwrap_or_default();
            if controls.len() > MAX_CAPSULE_CONTROLS {
                return Err(ProductError::InvalidInput);
            }
            let domain_controls: Vec<Vec<u8>> = controls
                .into_iter()
                .map(|evidence| evidence.to_canonical_bytes())
                .collect();

            let requested: BTreeSet<FactId> = fact_ids.iter().copied().collect();
            let mut collected = BTreeSet::new();
            let mut facts = Vec::new();
            let mut external_contents: Vec<FileContentRef> = Vec::new();

            if !requested.is_empty() {
                for resource in domain_resources {
                    let target = ResourceRef {
                        domain: target_domain,
                        resource,
                    };
                    let proofs = session.cached_resource_seal_proofs(target)?;
                    let kernel = session.kernel()?;
                    let read = kernel.open_read(caller, target_domain, resource, &proofs)?;
                    let ordered_ids: Vec<FactId> = match kernel.resource_kind(&read)? {
                        Some(ResourceKind::File) => kernel.file_history(&read)?.versions().to_vec(),
                        Some(ResourceKind::AppendLog) => {
                            kernel.log_history(&read)?.facts().to_vec()
                        }
                        Some(ResourceKind::Directory) => {
                            let tips = kernel.directory_tips(&read)?;
                            collect_directory_fact_ids_postorder(kernel, &read, tips.as_slice())?
                        }
                        None => Vec::new(),
                    };
                    for id in ordered_ids {
                        if requested.contains(&id) && collected.insert(id) {
                            let opened = kernel.read_fact(&read, id)?;
                            facts.push(opened.original().clone());
                            if let Some(content) =
                                external_content_from_metadata(&opened.body().metadata)
                            {
                                external_contents.push(content.clone());
                            }
                        }
                    }
                }
            }

            for &id in fact_ids {
                if !collected.contains(&id) {
                    return Err(RuleError::MissingFact(id).into());
                }
            }
            if facts.len() > MAX_CAPSULE_FACTS {
                return Err(ProductError::InvalidInput);
            }

            let mut capsule = DomainDeltaCapsuleV1 {
                parent_space_domain,
                target_domain,
                domain_controls,
                facts,
                objects: Vec::new(),
            };
            capsule.validate().map_err(|_| ProductError::InvalidInput)?;
            if capsule.to_canonical_bytes().len() > budget {
                return Err(ProductError::InvalidInput);
            }

            let domain_index = if external_contents.is_empty() {
                None
            } else {
                let handle = session
                    .kernel()?
                    .open_domain_index_handle(caller, target_domain)?;
                match session.load_domain_index_key(caller, &handle) {
                    Ok(index) => Some(index),
                    Err(IntentError::UnknownDomainIndexKey) => None,
                    Err(err) => return Err(err.into()),
                }
            };

            if let Some(index) = domain_index {
                let mut included_objects = BTreeSet::new();
                for content in external_contents {
                    let mut validator =
                        FileBodyClosureValidation::new(content.clone().into_root(), &index)?;
                    let mut body_objects = Vec::new();
                    let mut complete = true;
                    while let Some(binding) = validator.next_object() {
                        if session.retention()?.object_state(binding.object_id)
                            == ObjectState::Missing
                        {
                            complete = false;
                            break;
                        }
                        let obj = session.read_indexed_object(objects, binding.object_id)?;
                        validator.supply(&obj)?;
                        if !included_objects.contains(&binding.object_id) {
                            body_objects.push((binding.object_id, obj));
                        }
                    }
                    if !complete {
                        continue;
                    }
                    let _validated = validator.finish()?;
                    if capsule.objects.len() + body_objects.len() > MAX_CAPSULE_OBJECTS {
                        continue;
                    }
                    let prev_len = capsule.objects.len();
                    let mut new_ids = Vec::new();
                    for (obj_id, obj) in body_objects {
                        if included_objects.insert(obj_id) {
                            new_ids.push(obj_id);
                            capsule.objects.push(obj);
                        }
                    }
                    let valid_size =
                        capsule.validate().is_ok() && capsule.to_canonical_bytes().len() <= budget;
                    if !valid_size {
                        capsule.objects.truncate(prev_len);
                        for obj_id in new_ids {
                            included_objects.remove(&obj_id);
                        }
                    }
                }
            }

            Ok(capsule)
        })
    }

    pub fn accept_domain_delta_capsule(
        &mut self,
        capsule: &DomainDeltaCapsuleV1,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainDeltaCapsuleApplyReport, ProductError> {
        if capsule.validate().is_err() {
            return Err(ProductError::InvalidInput);
        }
        self.with_session_and_objects(|session, objects, caller| {
            let expected_identity_profile = {
                let kernel = session.kernel()?;
                let subject = kernel.caller_subject(caller)?;
                kernel
                    .authority(capsule.parent_space_domain)?
                    .can_read(subject.user)?;
                kernel.identity(subject.user)?.profile()
            };

            let mut decoded_controls = Vec::new();
            for raw in &capsule.domain_controls {
                let evidence = ControlEvidence::from_canonical_bytes(raw)
                    .map_err(|_| ProductError::InvalidInput)?;
                match &evidence {
                    ControlEvidence::DomainGenesis(genesis) => {
                        if genesis.domain != capsule.target_domain {
                            return Err(RuleError::WrongScope.into());
                        }
                    }
                    ControlEvidence::DomainControl(record) => {
                        if record.request.body.scope != ControlScope::Domain(capsule.target_domain)
                        {
                            return Err(RuleError::WrongScope.into());
                        }
                    }
                    ControlEvidence::DomainRecovery(recovery) => {
                        if recovery.domain != capsule.target_domain {
                            return Err(RuleError::WrongScope.into());
                        }
                    }
                    ControlEvidence::UserGenesis(_)
                    | ControlEvidence::UserControl(_)
                    | ControlEvidence::UserRecovery(_) => {}
                }
                decoded_controls.push(evidence);
            }

            for fact in &capsule.facts {
                if fact.encrypted.header.context.domain != capsule.target_domain {
                    return Err(RuleError::WrongScope.into());
                }
            }

            let mut report = DomainDeltaCapsuleApplyReport::default();
            let mut applied_controls = vec![false; decoded_controls.len()];
            let mut retained_facts = vec![false; capsule.facts.len()];
            let empty_seal = HistorySealIndex::empty(capsule.target_domain);
            let empty_commitment = empty_seal.commitment();

            loop {
                let mut progress = false;

                for (idx, evidence) in decoded_controls.iter().enumerate() {
                    if applied_controls[idx] {
                        continue;
                    }
                    if control_already_applied(session.kernel()?, capsule.target_domain, evidence) {
                        applied_controls[idx] = true;
                        continue;
                    }
                    let transition = control_to_transition(expected_identity_profile, evidence)?;
                    match session.apply_control(transition, entropy) {
                        Ok(()) => {
                            applied_controls[idx] = true;
                            report.controls_applied += 1;
                            progress = true;
                        }
                        Err(ref err) if is_deferrable_control_error(err) => {}
                        Err(err) => return Err(err.into()),
                    }
                }

                // Attempt to close any pending `DomainControl` whose seal basis is now satisfied.
                for evidence in &decoded_controls {
                    let ControlEvidence::DomainControl(record) = evidence else {
                        continue;
                    };
                    let control_id = DomainControlId::from_object_id(record.object_id());
                    let Some((predecessor, expected_seal)) = session
                        .kernel()?
                        .authority(capsule.target_domain)
                        .ok()
                        .and_then(|auth| auth.pending(control_id))
                        .map(|pending| {
                            (
                                pending.request.body.predecessor,
                                pending.request.body.action.seal,
                            )
                        })
                    else {
                        continue;
                    };
                    let candidate_seal = if expected_seal == empty_commitment {
                        Some(empty_seal.clone())
                    } else if let Ok(index) =
                        session
                            .kernel()?
                            .seal_index_for(caller, capsule.target_domain, predecessor)
                        && index.commitment() == expected_seal
                    {
                        Some(index)
                    } else {
                        let kernel = session.kernel()?;
                        let mut present_fact_ids = Vec::new();
                        for fact in &capsule.facts {
                            let ctx = &fact.encrypted.header.context;
                            if kernel.has_resource_fact(
                                capsule.target_domain,
                                ctx.resource,
                                fact.id(),
                            )? {
                                present_fact_ids.push(fact.id());
                            }
                        }
                        let set = CanonicalSet::new(present_fact_ids);
                        match kernel.history_seal_index(capsule.target_domain, &set) {
                            Ok(index) if index.commitment() == expected_seal => Some(index),
                            _ => None,
                        }
                    };

                    if let Some(seal_index) = candidate_seal {
                        match session.finish_domain(
                            capsule.target_domain,
                            control_id,
                            &seal_index,
                            entropy,
                        ) {
                            Ok(()) => {
                                progress = true;
                            }
                            Err(ref err) if is_deferrable_fact_error(err) => {}
                            Err(err) => return Err(err.into()),
                        }
                    }
                }

                if session.kernel()?.authority(capsule.target_domain).is_ok() {
                    match session.reconcile_domain_materials(caller, capsule.target_domain, entropy)
                    {
                        Ok(reconciled) => {
                            if !reconciled.cached_phase_secrets.is_empty()
                                || reconciled.cached_domain_index.is_some()
                            {
                                progress = true;
                            }
                        }
                        Err(
                            IntentError::Rule(
                                RuleError::NotAuthorized
                                | RuleError::ClosedPhase
                                | RuleError::MissingControl(_),
                            )
                            | IntentError::UnknownPhaseSecret
                            | IntentError::UnknownDomainIndexKey,
                        ) => {}
                        Err(err) => return Err(err.into()),
                    }
                }

                for (idx, fact) in capsule.facts.iter().enumerate() {
                    if retained_facts[idx] {
                        continue;
                    }
                    let ctx = &fact.encrypted.header.context;
                    if session.kernel()?.has_resource_fact(
                        capsule.target_domain,
                        ctx.resource,
                        fact.id(),
                    )? {
                        retained_facts[idx] = true;
                        continue;
                    }
                    match session.retain_history_candidate(fact, entropy) {
                        Ok(_) => {
                            retained_facts[idx] = true;
                            report.facts_retained += 1;
                            progress = true;
                        }
                        Err(ref err) if is_deferrable_fact_error(err) => {}
                        Err(err) => return Err(err.into()),
                    }
                }

                if !progress {
                    break;
                }
            }

            report.deferred_controls = applied_controls.iter().filter(|&&done| !done).count();
            report.deferred_facts = retained_facts.iter().filter(|&&done| !done).count();

            let mut capsule_object_map: BTreeMap<ObjectId, &CipherObjectV1> = BTreeMap::new();
            for obj in &capsule.objects {
                let id = ObjectDescriptor::of(obj).map_err(IntentError::from)?.id();
                capsule_object_map.insert(id, obj);
            }

            let domain_index = match session
                .kernel()?
                .open_domain_index_handle(caller, capsule.target_domain)
            {
                Ok(handle) => match session.load_domain_index_key(caller, &handle) {
                    Ok(index) => Some(index),
                    Err(IntentError::UnknownDomainIndexKey) => None,
                    Err(err) => return Err(err.into()),
                },
                Err(
                    RuleError::NotAuthorized
                    | RuleError::MissingControl(_)
                    | RuleError::ClosedPhase,
                ) => None,
                Err(err) => return Err(err.into()),
            };

            let mut missing_objects_set = BTreeSet::new();
            if let Some(index) = domain_index {
                for (idx, fact) in capsule.facts.iter().enumerate() {
                    if !retained_facts[idx] {
                        continue;
                    }
                    let ctx = &fact.encrypted.header.context;
                    let target = ResourceRef {
                        domain: capsule.target_domain,
                        resource: ctx.resource,
                    };
                    let proofs = session.cached_resource_seal_proofs(target)?;
                    let content = {
                        let kernel = session.kernel()?;
                        let read =
                            kernel.open_read(caller, target.domain, target.resource, &proofs)?;
                        let opened = kernel.read_fact(&read, fact.id())?;
                        external_content_from_metadata(&opened.body().metadata).cloned()
                    };
                    let Some(content) = content else {
                        continue;
                    };

                    let mut validator =
                        FileBodyClosureValidation::new(content.clone().into_root(), &index)?;
                    let mut to_cache: Vec<&CipherObjectV1> = Vec::new();
                    let mut to_cache_ids = BTreeSet::new();
                    let mut complete = true;
                    while let Some(binding) = validator.next_object() {
                        if let Some(&obj) = capsule_object_map.get(&binding.object_id) {
                            validator.supply(obj)?;
                            if session.retention()?.object_state(binding.object_id)
                                == ObjectState::Missing
                                && to_cache_ids.insert(binding.object_id)
                            {
                                to_cache.push(obj);
                            }
                        } else if session.retention()?.object_state(binding.object_id)
                            != ObjectState::Missing
                        {
                            let existing =
                                session.read_indexed_object(objects, binding.object_id)?;
                            validator.supply(&existing)?;
                        } else {
                            missing_objects_set.insert(binding.object_id);
                            complete = false;
                            break;
                        }
                    }
                    if complete {
                        let _validated = validator.finish()?;
                        for obj in to_cache {
                            let obj_id = ObjectDescriptor::of(obj).map_err(IntentError::from)?.id();
                            if session.retention()?.object_state(obj_id) == ObjectState::Missing {
                                let _cached = session.cache_object(objects, obj, entropy)?;
                                report.objects_cached += 1;
                            }
                        }
                    }
                }
            }
            report.missing_objects = missing_objects_set.into_iter().collect();

            Ok(report)
        })
    }
}
