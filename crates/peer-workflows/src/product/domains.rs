use std::collections::{BTreeMap, BTreeSet};

use protocol_crypto::{DomainIndexKey, EntropySource, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, DomainControlId, DomainVisibility, EntryName, FactId, GroupId, IntentNonce,
    InvitationId, OperationId, ProtocolProfileId, ResourceId, ResourceWritePolicy, SpaceId, UserId,
};
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
use replica_kernel::repository::{InstallationRepository, ObjectRepository, Repository};
use replica_kernel::{
    Appointment, Caller, ControlRecord, ControlStatus, Request, RuleError, SignedRequest, Subject,
};

use crate::directories::DirectoryWriteIntent;
use crate::{
    DomainRotationIntent, HistoryKeyGrantIntent, HistoryKeyGrantStatus, IntentError,
    ResourceSession,
};

use super::directories::DirectoryNameVersion;
use super::workflow::{
    CreateDomainWorkflow, CreateSpaceWorkflow, ProductOperation, ProductWorkflowState,
};
use super::{Host, ProductError, random};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainSummary {
    pub domain: AccessDomainId,
    pub owner: UserId,
    pub visibility: DomainVisibility,
    pub role: Option<Role>,
    pub phase: u64,
    pub status: ControlStatus,
    pub members: BTreeMap<UserId, Role>,
    pub groups: BTreeMap<GroupId, BTreeSet<UserId>>,
    pub pending_seal_facts: usize,
    pub crypto_ready: bool,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceSummary {
    pub space: SpaceId,
    pub default_domain: AccessDomainId,
    pub root_directory: ResourceId,
    pub names: Vec<DirectoryNameVersion>,
    pub owner: UserId,
    pub visibility: DomainVisibility,
    pub role: Option<Role>,
    pub member_count: usize,
    pub crypto_ready: bool,
    pub is_personal: bool,
}

impl<R: InstallationRepository, O: ObjectRepository> Host<R, O> {
    pub fn create_space(
        &mut self,
        operation: OperationId,
        space: SpaceId,
        profile: ProtocolProfileId,
        name: EntryName,
        entropy: &mut impl EntropySource,
    ) -> Result<SpaceSummary, ProductError> {
        self.create_space_with_visibility(
            operation,
            space,
            profile,
            name,
            DomainVisibility::PrivateEncrypted,
            entropy,
        )
    }

    pub fn create_space_with_visibility(
        &mut self,
        operation: OperationId,
        space: SpaceId,
        profile: ProtocolProfileId,
        name: EntryName,
        visibility: DomainVisibility,
        entropy: &mut impl EntropySource,
    ) -> Result<SpaceSummary, ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            let subject = session.kernel()?.caller_subject(caller)?;
            let (mut workflow, mut record) =
                match ProductOperation::load(session, subject, operation)? {
                    Some((op, record)) => {
                        let ProductWorkflowState::CreateSpace(ref state) = op.state else {
                            return Err(IntentError::OperationConflict.into());
                        };
                        if state.space != space
                            || state.profile != profile
                            || state.visibility != visibility
                            || state.name != name
                        {
                            return Err(IntentError::OperationConflict.into());
                        }
                        if state.completed {
                            return build_space_summary(session, caller, space);
                        }
                        (op, Some(record))
                    }
                    None => {
                        let op = ProductOperation {
                            subject,
                            id: operation,
                            state: ProductWorkflowState::CreateSpace(CreateSpaceWorkflow {
                                space,
                                profile,
                                visibility,
                                name: name.clone(),
                                domain_nonce: IntentNonce::from_bytes(random(entropy)?),
                                rotate_nonce: IntentNonce::from_bytes(random(entropy)?),
                                seal_nonce: IntentNonce::from_bytes(random(entropy)?),
                                completed: false,
                            }),
                        };
                        let revision = op.save(session, None, entropy)?;
                        let (_, stored) = ProductOperation::load(session, subject, operation)?
                            .ok_or(IntentError::InvalidOperation)?;
                        debug_assert_eq!(stored.revision, revision);
                        (op, Some(stored))
                    }
                };
            let ProductWorkflowState::CreateSpace(state) = workflow.state.clone() else {
                unreachable!();
            };

            let default_domain = space.default_domain();
            ensure_domain_and_phase_ready(
                session,
                caller,
                default_domain,
                profile,
                state.visibility,
                state.domain_nonce,
                state.rotate_nonce,
                OperationId::for_workflow_step(operation, 0),
                entropy,
            )?;

            directories.execute_with_stored_keys(
                session,
                caller,
                OperationId::for_workflow_step(operation, 1),
                DirectoryWriteIntent::InitializeSpace {
                    space,
                    profile,
                    name,
                    write_policy: ResourceWritePolicy::DomainEditors,
                },
                entropy,
            )?;

            seal_domain_with_nonce(session, caller, default_domain, state.seal_nonce, entropy)?;

            if let ProductWorkflowState::CreateSpace(ref mut s) = workflow.state {
                s.completed = true;
            }
            let expected = record.take().map(|r| r.revision);
            workflow.save(session, expected, entropy)?;
            build_space_summary(session, caller, space)
        })
    }

    pub fn rename_space(
        &mut self,
        operation: OperationId,
        space: SpaceId,
        name: EntryName,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            let status = directories.execute_with_stored_keys(
                session,
                caller,
                operation,
                DirectoryWriteIntent::RenameSpace {
                    space,
                    name,
                    observed: None,
                },
                entropy,
            )?;
            status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))
        })
    }

    pub fn space_summary(&mut self, space: SpaceId) -> Result<SpaceSummary, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            build_space_summary(session, caller, space)
        })
    }

    pub fn ensure_personal_space(
        &mut self,
        profile: ProtocolProfileId,
        name: EntryName,
        entropy: &mut impl EntropySource,
    ) -> Result<SpaceSummary, ProductError> {
        let user = self.caller()?.subject().user;
        let space = SpaceId::personal(user);
        match self.space_summary(space) {
            Ok(summary) => return Ok(summary),
            Err(ProductError::Rule(
                RuleError::MissingControl(_)
                | RuleError::NotAuthorized
                | RuleError::MissingResource(_),
            ))
            | Err(ProductError::MissingEntry) => {}
            Err(err) => return Err(err),
        }
        self.create_space(
            OperationId::for_personal_space(user),
            space,
            profile,
            name,
            entropy,
        )
    }

    pub fn list_spaces(&mut self) -> Result<Vec<SpaceSummary>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let domains = session.kernel()?.domain_ids();
            let mut spaces = Vec::new();
            for domain in domains {
                let Some(root) = (match session.kernel()?.space_root(caller, domain) {
                    Ok(root) => root,
                    Err(RuleError::NotAuthorized) => continue,
                    Err(error) => return Err(error.into()),
                }) else {
                    continue;
                };
                let proofs = session.cached_resource_seal_proofs(root)?;
                let handle =
                    session
                        .kernel()?
                        .open_read(caller, root.domain, root.resource, &proofs)?;
                let view = session.kernel()?.directory_view(&handle)?;
                if let Some(header) = view.space() {
                    spaces.push(space_summary_from_view(session, caller, domain, header)?);
                }
            }
            Ok(spaces)
        })
    }

    pub fn create_domain(
        &mut self,
        operation: OperationId,
        domain: AccessDomainId,
        profile: ProtocolProfileId,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainSummary, ProductError> {
        self.create_domain_with_visibility(
            operation,
            domain,
            profile,
            DomainVisibility::PrivateEncrypted,
            entropy,
        )
    }

    pub fn create_domain_with_visibility(
        &mut self,
        operation: OperationId,
        domain: AccessDomainId,
        profile: ProtocolProfileId,
        visibility: DomainVisibility,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainSummary, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let subject = session.kernel()?.caller_subject(caller)?;
            let (mut workflow, mut record) =
                match ProductOperation::load(session, subject, operation)? {
                    Some((op, record)) => {
                        let ProductWorkflowState::CreateDomain(ref state) = op.state else {
                            return Err(IntentError::OperationConflict.into());
                        };
                        if state.domain != domain
                            || state.profile != profile
                            || state.visibility != visibility
                        {
                            return Err(IntentError::OperationConflict.into());
                        }
                        if state.completed {
                            return build_domain_summary(session, caller, domain);
                        }
                        (op, Some(record))
                    }
                    None => {
                        let op = ProductOperation {
                            subject,
                            id: operation,
                            state: ProductWorkflowState::CreateDomain(CreateDomainWorkflow {
                                domain,
                                profile,
                                visibility,
                                domain_nonce: IntentNonce::from_bytes(random(entropy)?),
                                rotate_nonce: IntentNonce::from_bytes(random(entropy)?),
                                completed: false,
                            }),
                        };
                        op.save(session, None, entropy)?;
                        let (_, stored) = ProductOperation::load(session, subject, operation)?
                            .ok_or(IntentError::InvalidOperation)?;
                        (op, Some(stored))
                    }
                };
            let ProductWorkflowState::CreateDomain(state) = workflow.state.clone() else {
                unreachable!();
            };
            ensure_domain_and_phase_ready(
                session,
                caller,
                domain,
                profile,
                state.visibility,
                state.domain_nonce,
                state.rotate_nonce,
                OperationId::for_workflow_step(operation, 0),
                entropy,
            )?;
            if let ProductWorkflowState::CreateDomain(ref mut s) = workflow.state {
                s.completed = true;
            }
            let expected = record.take().map(|r| r.revision);
            workflow.save(session, expected, entropy)?;
            build_domain_summary(session, caller, domain)
        })
    }

    pub fn domain_summary(
        &mut self,
        domain: AccessDomainId,
    ) -> Result<DomainSummary, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            build_domain_summary(session, caller, domain)
        })
    }

    pub fn domain_members(
        &mut self,
        domain: AccessDomainId,
    ) -> Result<(UserId, BTreeMap<UserId, Role>), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let subject = kernel.caller_subject(caller)?;
            let authority = kernel.authority(domain)?;
            authority.can_read_content(subject.user)?;
            let owner = authority.owner()?;
            let members = authority.member_roles()?;
            Ok((owner, members))
        })
    }

    pub fn domain_groups(
        &mut self,
        domain: AccessDomainId,
    ) -> Result<BTreeMap<GroupId, BTreeSet<UserId>>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let subject = kernel.caller_subject(caller)?;
            let authority = kernel.authority(domain)?;
            authority.can_read_content(subject.user)?;
            Ok(authority.groups()?)
        })
    }

    pub fn domain_revoked_write_grants(
        &mut self,
        domain: AccessDomainId,
    ) -> Result<BTreeSet<InvitationId>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let subject = kernel.caller_subject(caller)?;
            let authority = kernel.authority(domain)?;
            authority.can_read_content(subject.user)?;
            Ok(authority.revoked_write_grants()?)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn set_domain_group_member(
        &mut self,
        operation: OperationId,
        domain: AccessDomainId,
        group: GroupId,
        user: UserId,
        active: bool,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<crate::OutboxExecution<ControlRecord<DomainProposal>>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.execute_or_enqueue_domain_group_member(
                caller, operation, domain, group, user, active, nonce, entropy,
            )?)
        })
    }

    pub fn revoke_write_resource_grant(
        &mut self,
        operation: OperationId,
        domain: AccessDomainId,
        grant: InvitationId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<crate::OutboxExecution<ControlRecord<DomainProposal>>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.execute_or_enqueue_domain_revoke_write_grant(
                caller, operation, domain, grant, nonce, entropy,
            )?)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn issue_write_resource_grant(
        &mut self,
        domain: AccessDomainId,
        resource: protocol_types::ResourceId,
        grantee: UserId,
        grant_id: InvitationId,
        profile: ProtocolProfileId,
        expires_at_unix_secs: Option<u64>,
        entropy: &mut impl EntropySource,
    ) -> Result<replica_kernel::SignedGrantV1, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.issue_write_resource_grant(
                caller,
                domain,
                resource,
                grantee,
                grant_id,
                profile,
                expires_at_unix_secs,
                entropy,
            )?)
        })
    }

    pub fn import_write_resource_grant(
        &mut self,
        grant: replica_kernel::SignedGrantV1,
        entropy: &mut impl EntropySource,
    ) -> Result<crate::WriteResourceGrantSummary, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.import_write_resource_grant(caller, grant, entropy)?)
        })
    }

    pub fn list_write_resource_grants(
        &mut self,
        domain: AccessDomainId,
        now_unix_secs: u64,
    ) -> Result<Vec<crate::WriteResourceGrantSummary>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.list_write_resource_grants(caller, domain, now_unix_secs)?)
        })
    }

    pub fn public_read_anchor(
        &mut self,
        domain: AccessDomainId,
        publisher: protocol_types::EndpointId,
    ) -> Result<crate::PublicReadAnchorV1, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.public_read_anchor(caller, domain, publisher)?)
        })
    }

    pub fn export_public_read_mirror(
        &mut self,
        domain: AccessDomainId,
    ) -> Result<crate::PublicReadMirrorBundleV1, ProductError> {
        self.with_session_and_objects(|session, objects, _| {
            Ok(session.export_public_read_mirror(objects, domain)?)
        })
    }

    pub fn import_public_read_mirror(
        &mut self,
        anchor: &crate::PublicReadAnchorV1,
        bundle: &crate::PublicReadMirrorBundleV1,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainSummary, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            session.import_public_read_mirror(objects, caller, anchor, bundle, entropy)?;
            build_domain_summary(session, caller, anchor.domain)
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn export_public_read_mirror_dir(
        &mut self,
        domain: AccessDomainId,
        dir: &std::path::Path,
    ) -> Result<crate::PublicReadMirrorManifestV1, ProductError> {
        use protocol_types::codec::WireValue;
        use std::io::Write;

        let bundle = self.export_public_read_mirror(domain)?;
        let manifest = bundle.manifest.clone();
        std::fs::create_dir_all(dir)?;
        for (name, bytes) in [
            ("manifest.cbor", manifest.to_canonical_bytes()),
            ("bundle.cbor", bundle.to_canonical_bytes()),
        ] {
            let final_path = dir.join(name);
            let tmp_path = dir.join(format!("{name}.tmp"));
            if final_path
                .symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return Err(ProductError::InvalidInput);
            }
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp_path, &final_path)?;
        }
        std::fs::File::open(dir)?.sync_all()?;
        Ok(manifest)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn import_public_read_mirror_dir(
        &mut self,
        anchor: &crate::PublicReadAnchorV1,
        dir: &std::path::Path,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainSummary, ProductError> {
        use protocol_types::codec::WireValue;

        let manifest_path = dir.join("manifest.cbor");
        let bundle_path = dir.join("bundle.cbor");
        for path in [&manifest_path, &bundle_path] {
            if path
                .symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return Err(ProductError::InvalidInput);
            }
        }
        let manifest_bytes = std::fs::read(&manifest_path)?;
        let bundle_bytes = std::fs::read(&bundle_path)?;
        let manifest = crate::PublicReadMirrorManifestV1::from_canonical_bytes(&manifest_bytes)
            .map_err(|e| ProductError::Intent(IntentError::Decode(e)))?;
        let bundle = crate::PublicReadMirrorBundleV1::from_canonical_bytes(&bundle_bytes)
            .map_err(|e| ProductError::Intent(IntentError::Decode(e)))?;
        if bundle.manifest != manifest {
            return Err(ProductError::InvalidInput);
        }
        self.import_public_read_mirror(anchor, &bundle, entropy)
    }

    pub fn list_domains(&mut self) -> Result<Vec<DomainSummary>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let domains = session.kernel()?.domain_ids();
            let mut out = Vec::new();
            for domain in domains {
                match build_domain_summary(session, caller, domain) {
                    Ok(summary) => out.push(summary),
                    Err(ProductError::Rule(RuleError::NotAuthorized)) => continue,
                    Err(error) => return Err(error),
                }
            }
            Ok(out)
        })
    }

    pub fn seal_domain(
        &mut self,
        domain: AccessDomainId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<DomainControlId>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            seal_domain_with_nonce(session, caller, domain, nonce, entropy)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn set_domain_member(
        &mut self,
        rotation_operation: OperationId,
        domain: AccessDomainId,
        profile: ProtocolProfileId,
        user: UserId,
        role: Option<Role>,
        change_nonce: IntentNonce,
        rotate_nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainSummary, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            set_domain_member_inner(
                session,
                caller,
                rotation_operation,
                domain,
                profile,
                user,
                role,
                change_nonce,
                rotate_nonce,
                entropy,
            )?;
            build_domain_summary(session, caller, domain)
        })
    }

    pub fn grant_domain_history(
        &mut self,
        operation: OperationId,
        intent: HistoryKeyGrantIntent,
        entropy: &mut impl EntropySource,
    ) -> Result<HistoryKeyGrantStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            if session.history_key_grant_status(caller, operation).is_err() {
                session.prepare_history_key_grant_with_stored_keys(
                    caller, operation, intent, entropy,
                )?;
            }
            session.advance_history_key_grant_with_stored_key(caller, operation, entropy)?;
            Ok(session.history_key_grant_status(caller, operation)?)
        })
    }

    pub fn load_domain_phase_secret(
        &mut self,
        domain: AccessDomainId,
    ) -> Result<
        (
            protocol_types::envelope::PhaseSecretCommitment,
            protocol_crypto::PhaseSecret,
        ),
        ProductError,
    > {
        self.with_session_and_objects(|session, _, caller| {
            let handle = session.kernel()?.open_phase_secret_handle(caller, domain)?;
            let commitment = session.kernel()?.phase_secret_binding(&handle)?.commitment;
            let secret = session.load_phase_secret(caller, &handle)?;
            Ok((commitment, secret))
        })
    }

    pub fn prepare_realtime_broadcast(
        &mut self,
        domain: AccessDomainId,
    ) -> Result<
        (
            protocol_types::envelope::PhaseSecretCommitment,
            protocol_crypto::PhaseSecret,
        ),
        ProductError,
    > {
        self.prepare_realtime_broadcast_with_mode(domain, true)
    }

    pub fn prepare_realtime_broadcast_with_mode(
        &mut self,
        domain: AccessDomainId,
        require_write: bool,
    ) -> Result<
        (
            protocol_types::envelope::PhaseSecretCommitment,
            protocol_crypto::PhaseSecret,
        ),
        ProductError,
    > {
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let local = kernel.caller_subject(caller)?;
            let authority = kernel.authority(domain)?;
            authority.can_read_content(local.user)?;
            if require_write {
                let role = authority
                    .member_role(local.user)?
                    .ok_or(RuleError::NotAuthorized)?;
                if role == Role::Viewer {
                    return Err(RuleError::NotAuthorized.into());
                }
            }
            let handle = kernel.open_phase_secret_handle(caller, domain)?;
            let commitment = kernel.phase_secret_binding(&handle)?.commitment;
            let secret = session.load_phase_secret(caller, &handle)?;
            Ok((commitment, secret))
        })
    }

    pub fn authorize_realtime_peer(
        &mut self,
        peer: replica_kernel::Subject,
        domain: AccessDomainId,
        require_write: bool,
    ) -> Result<
        (
            protocol_types::envelope::PhaseSecretCommitment,
            protocol_crypto::PhaseSecret,
        ),
        ProductError,
    > {
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let local = kernel.caller_subject(caller)?;
            let authority = kernel.authority(domain)?;
            authority.can_read_content(local.user)?;
            if require_write {
                let role = authority
                    .member_role(peer.user)?
                    .ok_or(RuleError::NotAuthorized)?;
                if role == Role::Viewer {
                    return Err(RuleError::NotAuthorized.into());
                }
            } else if authority.visibility() != DomainVisibility::PublicRead {
                authority.can_read(peer.user)?;
            }
            let _ = kernel.identity(peer.user)?.current_device(peer.device)?;
            let handle = kernel.open_phase_secret_handle(caller, domain)?;
            let commitment = kernel.phase_secret_binding(&handle)?.commitment;
            let secret = session.load_phase_secret(caller, &handle)?;
            Ok((commitment, secret))
        })
    }

    pub fn domain_peer_endpoints(
        &mut self,
        domain: AccessDomainId,
    ) -> Result<Vec<(replica_kernel::Subject, protocol_types::EndpointId)>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let local = kernel.caller_subject(caller)?;
            let authority = kernel.authority(domain)?;
            authority.can_read_content(local.user)?;
            let members = authority.member_roles()?;
            let mut out = Vec::new();
            for user in members.keys() {
                if let Ok(identity) = kernel.identity(*user) {
                    for dev in identity.active_devices()? {
                        let subj = dev.registration().subject;
                        if subj != local {
                            out.push((subj, dev.registration().endpoint));
                        }
                    }
                }
            }
            Ok(out)
        })
    }

    pub fn receive_domain_management_request_from_verified_peer(
        &mut self,
        peer: Subject,
        expected_identity_profile: protocol_types::IdentityProfileId,
        default_protocol_profile: ProtocolProfileId,
        request: replica_kernel::replication::ManagementSubmitRequest,
        now_unix_secs: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<replica_kernel::replication::ManagementSubmitResponse, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(
                session.receive_domain_management_request_from_verified_peer(
                    caller,
                    peer,
                    expected_identity_profile,
                    default_protocol_profile,
                    request,
                    now_unix_secs,
                    entropy,
                )?,
            )
        })
    }
}

pub(crate) fn ensure_domain_created<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    domain: AccessDomainId,
    visibility: DomainVisibility,
    domain_nonce: IntentNonce,
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    let subject = session.kernel()?.caller_subject(caller)?;
    if session.kernel()?.authority(domain).is_err() {
        let index = DomainIndexKey::generate(domain, entropy)?;
        let management = ManagementSigningKey::generate(ControlScope::Domain(domain), entropy)?;
        let appointment = Appointment::new(0, subject, &management)?;
        let owner_ref = session
            .kernel()?
            .identity(subject.user)?
            .current_device(subject.device)?
            .reference();
        let signer = session.local_device_key(subject)?;
        let genesis = DomainGenesis::sign_with_visibility(
            domain,
            owner_ref,
            appointment,
            owner_ref,
            index.commitment(),
            visibility,
            domain_nonce,
            &signer,
        )?;
        session.create_domain_with_management(caller, &genesis, &index, &management, entropy)?;
    } else if session.kernel()?.authority(domain)?.visibility() != visibility {
        return Err(IntentError::OperationConflict.into());
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
pub(crate) fn ensure_domain_and_phase_ready<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    domain: AccessDomainId,
    profile: ProtocolProfileId,
    visibility: DomainVisibility,
    domain_nonce: IntentNonce,
    rotate_nonce: IntentNonce,
    rotate_op: OperationId,
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    ensure_domain_created(session, caller, domain, visibility, domain_nonce, entropy)?;
    if session.open_crypto_ready(caller, domain).is_err() {
        if session.domain_rotation_status(caller, rotate_op).is_ok() {
            match session.advance_domain_rotation_with_stored_keys(caller, rotate_op, entropy) {
                Ok(_) => return Ok(()),
                Err(IntentError::Rule(RuleError::StaleGeneration))
                    if session
                        .kernel()?
                        .authority(domain)?
                        .qualified_phase()
                        .is_ok_and(|phase| phase > 0) => {}
                Err(error) => return Err(error.into()),
            }
        } else if matches!(
            session.kernel()?.open_phase_secret_handle(caller, domain),
            Err(RuleError::WaitingKeys)
        ) {
            let base = session.kernel()?.authority(domain)?.current_control()?;
            session.prepare_domain_rotation_with_stored_key(
                caller,
                rotate_op,
                DomainRotationIntent {
                    domain,
                    base,
                    profile,
                    nonce: rotate_nonce,
                    seal: HistorySealIndex::empty(domain),
                },
                entropy,
            )?;
            session.advance_domain_rotation_with_stored_keys(caller, rotate_op, entropy)?;
            return Ok(());
        }
        session.cache_current_phase_secret_with_stored_key(caller, domain, entropy)?;
        session.cache_current_domain_index_key_with_stored_key(caller, domain, entropy)?;
        session.open_crypto_ready(caller, domain)?;
    }
    Ok(())
}

pub(crate) fn seal_domain_with_nonce<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    domain: AccessDomainId,
    nonce: IntentNonce,
    entropy: &mut impl EntropySource,
) -> Result<Option<DomainControlId>, ProductError> {
    if let Some(pending_id) = pending_head_if_waiting_seal(session, domain)? {
        let pending = session
            .kernel()?
            .authority(domain)?
            .pending(pending_id)
            .cloned()
            .ok_or(RuleError::InvalidChange)?;
        if pending.request.body.action.change == DomainChange::Seal {
            let index = session.kernel()?.seal_index_for(
                caller,
                domain,
                pending.request.body.predecessor,
            )?;
            if index.commitment() == pending.request.body.action.seal {
                session.finish_domain(domain, pending_id, &index, entropy)?;
                return Ok(Some(pending_id));
            }
        }
        return Err(RuleError::WaitingSeal.into());
    }

    let seal = session.kernel()?.current_seal_index(caller, domain)?;
    if seal.claims().is_empty() {
        return Ok(None);
    }
    let record = issue_domain_proposal_with_stored_keys(
        session,
        caller,
        domain,
        DomainProposal {
            change: DomainChange::Seal,
            seal: seal.commitment(),
        },
        nonce,
        entropy,
    )?;
    let control = DomainControlId::from_object_id(record.object_id());
    session.finish_domain(domain, control, &seal, entropy)?;
    Ok(Some(control))
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
pub(crate) fn set_domain_member_inner<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    rotation_operation: OperationId,
    domain: AccessDomainId,
    profile: ProtocolProfileId,
    user: UserId,
    role: Option<Role>,
    change_nonce: IntentNonce,
    rotate_nonce: IntentNonce,
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    if let Some(pending_id) = pending_head_if_waiting_seal(session, domain)? {
        let pending = session
            .kernel()?
            .authority(domain)?
            .pending(pending_id)
            .cloned()
            .ok_or(RuleError::InvalidChange)?;
        if pending.request.body.action.change == (DomainChange::SetMember { user, role })
            && pending.request.body.nonce == change_nonce
        {
            let index = session.kernel()?.seal_index_for(
                caller,
                domain,
                pending.request.body.predecessor,
            )?;
            if index.commitment() == pending.request.body.action.seal {
                session.finish_domain(domain, pending_id, &index, entropy)?;
            } else {
                return Err(RuleError::WaitingSeal.into());
            }
        } else {
            return Err(RuleError::WaitingSeal.into());
        }
    } else if session.kernel()?.authority(domain)?.member_role(user)? != role {
        let seal = session.kernel()?.current_seal_index(caller, domain)?;
        let record = issue_domain_proposal_with_stored_keys(
            session,
            caller,
            domain,
            DomainProposal {
                change: DomainChange::SetMember { user, role },
                seal: seal.commitment(),
            },
            change_nonce,
            entropy,
        )?;
        let control = DomainControlId::from_object_id(record.object_id());
        session.finish_domain(domain, control, &seal, entropy)?;
    }

    let base = session.kernel()?.authority(domain)?.current_control()?;
    if session
        .domain_rotation_status(caller, rotation_operation)
        .is_err()
    {
        session.prepare_domain_rotation_with_stored_key(
            caller,
            rotation_operation,
            DomainRotationIntent {
                domain,
                base,
                profile,
                nonce: rotate_nonce,
                seal: HistorySealIndex::empty(domain),
            },
            entropy,
        )?;
    }
    session.advance_domain_rotation_with_stored_keys(caller, rotation_operation, entropy)?;
    Ok(())
}

pub(crate) fn issue_domain_proposal_with_stored_keys<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    domain: AccessDomainId,
    action: DomainProposal,
    nonce: IntentNonce,
    entropy: &mut impl EntropySource,
) -> Result<ControlRecord<DomainProposal>, ProductError> {
    let kernel = session.kernel()?;
    let subject = kernel.caller_subject(caller)?;
    let authority = kernel.authority(domain)?;
    let predecessor = authority.current_control()?;
    let term = authority.manager()?.term;
    let requester = kernel
        .identity(subject.user)?
        .current_device(subject.device)?
        .reference();
    let signer = session.local_device_key(subject)?;
    let request = SignedRequest::sign(
        Request {
            scope: ControlScope::Domain(domain),
            predecessor,
            term,
            requester,
            nonce,
            action,
        },
        &signer,
    )?;
    Ok(session.issue_domain_control_with_stored_key(caller, request, entropy)?)
}

fn pending_head_if_waiting_seal<R: Repository>(
    session: &ResourceSession<R>,
    domain: AccessDomainId,
) -> Result<Option<DomainControlId>, ProductError> {
    let authority = session.kernel()?.authority(domain)?;
    if authority.status() != ControlStatus::WaitingSeal {
        return Ok(None);
    }
    let heads = authority.heads();
    let [only] = heads.as_slice() else {
        return Err(RuleError::ControlFork.into());
    };
    Ok(Some(*only))
}

pub(crate) fn build_domain_summary<R: Repository>(
    session: &ResourceSession<R>,
    caller: &Caller,
    domain: AccessDomainId,
) -> Result<DomainSummary, ProductError> {
    let kernel = session.kernel()?;
    let subject = kernel.caller_subject(caller)?;
    let authority = kernel.authority(domain)?;
    authority.can_read_content(subject.user)?;
    let members = authority.member_roles()?;
    let groups = authority.groups()?;
    let owner = authority.owner()?;
    let visibility = authority.visibility();
    let role = members.get(&subject.user).copied();
    let phase = authority.qualified_phase()?;
    let status = authority.status();
    let pending_seal_facts = match kernel.current_seal_index(caller, domain) {
        Ok(index) => index
            .claims()
            .values()
            .map(|set| set.as_slice().len())
            .sum(),
        Err(RuleError::WaitingSeal | RuleError::NotAuthorized) => 0,
        Err(error) => return Err(error.into()),
    };
    let crypto_ready = session.open_crypto_ready(caller, domain).is_ok();
    Ok(DomainSummary {
        domain,
        owner,
        visibility,
        role,
        phase,
        status,
        members,
        groups,
        pending_seal_facts,
        crypto_ready,
    })
}

fn build_space_summary<R: Repository>(
    session: &ResourceSession<R>,
    caller: &Caller,
    space: SpaceId,
) -> Result<SpaceSummary, ProductError> {
    let root = space.root_ref();
    let proofs = session.cached_resource_seal_proofs(root)?;
    let handle = session
        .kernel()?
        .open_read(caller, root.domain, root.resource, &proofs)?;
    let view = session.kernel()?.directory_view(&handle)?;
    let header = view.space().ok_or(ProductError::MissingEntry)?;
    if header.space() != space {
        return Err(ProductError::InvalidInput);
    }
    space_summary_from_view(session, caller, root.domain, header)
}

fn space_summary_from_view<R: Repository>(
    session: &ResourceSession<R>,
    caller: &Caller,
    domain: AccessDomainId,
    header: &replica_kernel::files::SpaceHeader,
) -> Result<SpaceSummary, ProductError> {
    let (local_user, owner, visibility, role, member_count) = {
        let kernel = session.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        let authority = kernel.authority(domain)?;
        authority.can_read_content(subject.user)?;
        let owner = authority.owner()?;
        let visibility = authority.visibility();
        let role = authority.member_role(subject.user)?;
        let member_count = authority.member_count()?;
        (subject.user, owner, visibility, role, member_count)
    };
    let crypto_ready = session.open_crypto_ready(caller, domain).is_ok();
    let names = header
        .names()
        .iter()
        .map(|(fact, name)| DirectoryNameVersion {
            fact: *fact,
            name: name.clone(),
        })
        .collect();
    let space = header.space();
    Ok(SpaceSummary {
        space,
        default_domain: domain,
        root_directory: space.root_directory(),
        names,
        owner,
        visibility,
        role,
        member_count,
        crypto_ready,
        is_personal: space == SpaceId::personal(local_user) && owner == local_user,
    })
}
