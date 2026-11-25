use protocol_crypto::EntropySource;
use protocol_types::{
    AccessDomainId, DomainControlId, GroupId, IntentNonce, InvitationId, OperationId,
    ProtocolProfileId, UserId,
};
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, ControlRecord, RuleError, SignedGrantV1};

use super::super::ResourceSession;
use super::{RefreshMode, refresh_domain_for_member, refresh_user_domains_on_local_host};
use crate::IntentError;
use crate::control_evidence::ControlEvidenceKey;
use crate::journal::SessionEvent;
use crate::outbox::{OutboxEvent, OutboxExecution, OutboxIntent, OutboxPhase, OutboxRequest};

impl<R: Repository> ResourceSession<R> {
    pub fn execute_or_enqueue_user_changes(
        &mut self,
        caller: &Caller,
        id: OperationId,
        profile: ProtocolProfileId,
        changes: DeviceChanges,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<ControlRecord<DeviceChanges>>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let identity = self.kernel()?.identity(subject.user)?;
        let id_profile = identity.profile();
        let intent = OutboxIntent::UserChanges {
            profile: id_profile,
            changes: changes.clone(),
        };
        if let Some(existing) = self.outbox.get(id) {
            if existing.intent != intent || existing.nonce != nonce || existing.requester != subject
            {
                return Err(IntentError::OutboxOperationConflict);
            }
            return match &existing.phase {
                OutboxPhase::FailedClosed | OutboxPhase::Rejected(_) => {
                    Err(IntentError::OutboxRejected)
                }
                _ => Ok(OutboxExecution::Queued(existing.status())),
            };
        }
        let (predecessor, term, manager_host, requester_ref) = (
            identity.current_control()?,
            identity.manager()?.term,
            identity.manager()?.host,
            identity.current_device(subject.device)?.reference(),
        );
        let request = self.sign_user_changes_request(
            subject,
            predecessor,
            term,
            requester_ref,
            nonce,
            changes,
        )?;
        if manager_host == subject {
            let record = self.issue_user_control_with_stored_key(caller, request, entropy)?;
            refresh_user_domains_on_local_host(
                self,
                caller,
                subject.user,
                profile,
                !record.request.body.action.enroll.is_empty(),
                record.object_id(),
                entropy,
            )?;
            return Ok(OutboxExecution::Executed(record));
        }
        let event = OutboxEvent::Enqueue {
            id,
            requester: subject,
            intent: Box::new(intent),
            nonce,
            request: OutboxRequest::User(Box::new(request)),
        };
        self.outbox.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
        Ok(OutboxExecution::Queued(
            self.outbox
                .status(id)
                .ok_or(IntentError::InvalidOutboxOperation)?,
        ))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn execute_or_enqueue_domain_member(
        &mut self,
        caller: &Caller,
        id: OperationId,
        domain: AccessDomainId,
        profile: ProtocolProfileId,
        user: UserId,
        role: Option<Role>,
        grant_prior_history: bool,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let intent = OutboxIntent::DomainMember {
            domain,
            profile,
            user,
            role,
            grant_prior_history: role.is_some() && grant_prior_history,
        };
        if let Some(existing) = self.outbox.get(id) {
            if existing.intent != intent || existing.nonce != nonce || existing.requester != subject
            {
                return Err(IntentError::OutboxOperationConflict);
            }
            return match &existing.phase {
                OutboxPhase::FailedClosed | OutboxPhase::Rejected(_) => {
                    Err(IntentError::OutboxRejected)
                }
                _ => Ok(OutboxExecution::Queued(existing.status())),
            };
        }

        let (predecessor, term, manager_host, requester_ref, existing_role, caller_role, seal) = {
            let kernel = self.kernel()?;
            let authority = kernel.authority(domain)?;
            let caller_role = authority
                .member_role(subject.user)?
                .ok_or(RuleError::NotAuthorized)?;
            let existing_role = authority.member_role(user)?;
            if existing_role == Some(Role::Owner) || role == Some(Role::Owner) {
                return Err(RuleError::InvalidChange.into());
            }
            if existing_role.is_some_and(|r| !caller_role.can_manage(r))
                || role.is_some_and(|r| !caller_role.can_manage(r))
            {
                return Err(RuleError::NotAuthorized.into());
            }
            (
                authority.current_control()?,
                authority.manager()?.term,
                authority.manager()?.host,
                kernel
                    .identity(subject.user)?
                    .current_device(subject.device)?
                    .reference(),
                existing_role,
                caller_role,
                kernel.current_seal_index(caller, domain)?,
            )
        };
        let _ = caller_role;

        if manager_host == subject {
            let record = if existing_role == role {
                let target_control = self.kernel()?.authority(domain)?.current_control()?;
                refresh_domain_for_member(
                    self,
                    caller,
                    domain,
                    profile,
                    user,
                    match role {
                        Some(_) => RefreshMode::MemberActive {
                            grant_prior_history,
                        },
                        None => RefreshMode::MemberRemoved,
                    },
                    target_control.object_id(),
                    entropy,
                )?;
                let current_id = self.kernel()?.authority(domain)?.current_control()?;
                let Some(evidence) =
                    self.local_control_evidence(ControlEvidenceKey::Domain(domain, current_id))?
                else {
                    return Err(IntentError::InvalidSessionState);
                };
                match evidence {
                    crate::ControlEvidence::DomainControl(rec) => *rec,
                    _ => return Err(IntentError::InvalidSessionState),
                }
            } else {
                let request = self.sign_domain_proposal_request(
                    subject,
                    domain,
                    predecessor,
                    term,
                    requester_ref,
                    nonce,
                    DomainProposal {
                        change: DomainChange::SetMember { user, role },
                        seal: seal.commitment(),
                    },
                )?;
                let record = self.issue_domain_control_with_stored_key(caller, request, entropy)?;
                let control = DomainControlId::from_object_id(record.object_id());
                if !self
                    .kernel()?
                    .authority(domain)?
                    .is_control_ready(control)?
                {
                    self.finish_domain(domain, control, &seal, entropy)?;
                }
                refresh_domain_for_member(
                    self,
                    caller,
                    domain,
                    profile,
                    user,
                    match role {
                        Some(_) => RefreshMode::MemberActive {
                            grant_prior_history,
                        },
                        None => RefreshMode::MemberRemoved,
                    },
                    record.object_id(),
                    entropy,
                )?;
                record
            };
            return Ok(OutboxExecution::Executed(record));
        }

        if existing_role == role {
            return Err(RuleError::InvalidChange.into());
        }
        let request = self.sign_domain_proposal_request(
            subject,
            domain,
            predecessor,
            term,
            requester_ref,
            nonce,
            DomainProposal {
                change: DomainChange::SetMember { user, role },
                seal: seal.commitment(),
            },
        )?;
        let event = OutboxEvent::Enqueue {
            id,
            requester: subject,
            intent: Box::new(intent),
            nonce,
            request: OutboxRequest::Domain(Box::new(request)),
        };
        self.outbox.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
        Ok(OutboxExecution::Queued(
            self.outbox
                .status(id)
                .ok_or(IntentError::InvalidOutboxOperation)?,
        ))
    }

    pub fn execute_or_enqueue_domain_seal(
        &mut self,
        caller: &Caller,
        id: OperationId,
        domain: AccessDomainId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let intent = OutboxIntent::DomainSeal { domain };
        if let Some(existing) = self.outbox.get(id) {
            if existing.intent != intent || existing.nonce != nonce || existing.requester != subject
            {
                return Err(IntentError::OutboxOperationConflict);
            }
            return match &existing.phase {
                OutboxPhase::FailedClosed | OutboxPhase::Rejected(_) => {
                    Err(IntentError::OutboxRejected)
                }
                _ => Ok(OutboxExecution::Queued(existing.status())),
            };
        }
        let (predecessor, term, manager_host, requester_ref, seal) = {
            let kernel = self.kernel()?;
            let authority = kernel.authority(domain)?;
            authority.can_edit(subject.user)?;
            (
                authority.current_control()?,
                authority.manager()?.term,
                authority.manager()?.host,
                kernel
                    .identity(subject.user)?
                    .current_device(subject.device)?
                    .reference(),
                kernel.current_seal_index(caller, domain)?,
            )
        };
        if seal.claims().is_empty() {
            return Err(RuleError::NotAuthorized.into());
        }
        let request = self.sign_domain_proposal_request(
            subject,
            domain,
            predecessor,
            term,
            requester_ref,
            nonce,
            DomainProposal {
                change: DomainChange::Seal,
                seal: seal.commitment(),
            },
        )?;
        if manager_host == subject {
            let record = self.issue_domain_control_with_stored_key(caller, request, entropy)?;
            let control = DomainControlId::from_object_id(record.object_id());
            if !self
                .kernel()?
                .authority(domain)?
                .is_control_ready(control)?
            {
                self.finish_domain(domain, control, &seal, entropy)?;
            }
            return Ok(OutboxExecution::Executed(record));
        }
        let event = OutboxEvent::Enqueue {
            id,
            requester: subject,
            intent: Box::new(intent),
            nonce,
            request: OutboxRequest::Domain(Box::new(request)),
        };
        self.outbox.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
        Ok(OutboxExecution::Queued(
            self.outbox
                .status(id)
                .ok_or(IntentError::InvalidOutboxOperation)?,
        ))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn execute_or_enqueue_domain_grant_admission(
        &mut self,
        caller: &Caller,
        id: OperationId,
        profile: ProtocolProfileId,
        grant: SignedGrantV1,
        user: UserId,
        nonce: IntentNonce,
        now_unix_secs: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let Some(admit) = grant.admit_member() else {
            return Err(RuleError::InvalidChange.into());
        };
        let domain = admit.domain;
        let include_history = admit.include_history;
        let target_role = admit.role;
        let domain_genesis = admit.domain_genesis;
        let audience_max = admit.audience.max_uses();
        let expected_user = admit.audience.expected_user();
        grant.verify_signature()?;
        if grant
            .expires_at_unix_secs
            .is_some_and(|exp| now_unix_secs > exp)
        {
            return Err(RuleError::NotAuthorized.into());
        }
        if expected_user.is_some_and(|exp| exp != user) {
            return Err(RuleError::WrongSubject.into());
        }

        let subject = self.kernel()?.caller_subject(caller)?;
        let intent = OutboxIntent::DomainGrantAdmission {
            domain,
            profile,
            grant: Box::new(grant.clone()),
            user,
        };
        if let Some(existing) = self.outbox.get(id) {
            if existing.intent != intent || existing.nonce != nonce || existing.requester != subject
            {
                return Err(IntentError::OutboxOperationConflict);
            }
            return match &existing.phase {
                OutboxPhase::FailedClosed | OutboxPhase::Rejected(_) => {
                    Err(IntentError::OutboxRejected)
                }
                _ => Ok(OutboxExecution::Queued(existing.status())),
            };
        }

        let (predecessor, term, manager_host, requester_ref, seal) = {
            let kernel = self.kernel()?;
            let authority = kernel.authority(domain)?;
            if authority.domain_index_binding().genesis != domain_genesis {
                return Err(RuleError::WrongScope.into());
            }
            if authority.is_grant_revoked(grant.grant_id)? {
                return Err(RuleError::NotAuthorized.into());
            }
            let current_uses = authority.grant_use_count(grant.grant_id)?;
            if audience_max.is_some_and(|max| current_uses >= max) {
                return Err(RuleError::InvalidChange.into());
            }
            let caller_role = authority
                .member_role(subject.user)?
                .ok_or(RuleError::NotAuthorized)?;
            if !matches!(caller_role, Role::Owner | Role::Manager { .. }) {
                return Err(RuleError::NotAuthorized.into());
            }
            let issuer_role = authority
                .member_role(grant.issuer.subject.user)?
                .ok_or(RuleError::NotAuthorized)?;
            if !issuer_role.can_manage(target_role) {
                return Err(RuleError::NotAuthorized.into());
            }
            kernel
                .identity(grant.issuer.subject.user)?
                .current_device(grant.issuer.subject.device)?;
            if authority.member_role(user)?.is_some() {
                return Err(RuleError::InvalidChange.into());
            }
            (
                authority.current_control()?,
                authority.manager()?.term,
                authority.manager()?.host,
                kernel
                    .identity(subject.user)?
                    .current_device(subject.device)?
                    .reference(),
                kernel.current_seal_index(caller, domain)?,
            )
        };

        let phase_grant = self.build_optional_phase_access_grant(
            caller,
            domain,
            user,
            include_history,
            nonce,
            entropy,
        )?;
        let request = self.sign_domain_proposal_request(
            subject,
            domain,
            predecessor,
            term,
            requester_ref,
            nonce,
            DomainProposal {
                change: DomainChange::AdmitMemberWithGrant {
                    grant: Box::new(grant),
                    user,
                    phase_grant,
                },
                seal: seal.commitment(),
            },
        )?;

        if manager_host == subject {
            let record = self.issue_domain_control_with_stored_key(caller, request, entropy)?;
            let control = DomainControlId::from_object_id(record.object_id());
            if !self
                .kernel()?
                .authority(domain)?
                .is_control_ready(control)?
            {
                self.finish_domain(domain, control, &seal, entropy)?;
            }
            refresh_domain_for_member(
                self,
                caller,
                domain,
                profile,
                user,
                RefreshMode::MemberActive {
                    grant_prior_history: include_history,
                },
                record.object_id(),
                entropy,
            )?;
            return Ok(OutboxExecution::Executed(record));
        }

        let event = OutboxEvent::Enqueue {
            id,
            requester: subject,
            intent: Box::new(intent),
            nonce,
            request: OutboxRequest::Domain(Box::new(request)),
        };
        self.outbox.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
        Ok(OutboxExecution::Queued(
            self.outbox
                .status(id)
                .ok_or(IntentError::InvalidOutboxOperation)?,
        ))
    }

    pub fn execute_or_enqueue_domain_revoke_grant(
        &mut self,
        caller: &Caller,
        id: OperationId,
        domain: AccessDomainId,
        grant_id: InvitationId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let intent = OutboxIntent::DomainRevokeGrant { domain, grant_id };
        if let Some(existing) = self.outbox.get(id) {
            if existing.intent != intent || existing.nonce != nonce || existing.requester != subject
            {
                return Err(IntentError::OutboxOperationConflict);
            }
            return match &existing.phase {
                OutboxPhase::FailedClosed | OutboxPhase::Rejected(_) => {
                    Err(IntentError::OutboxRejected)
                }
                _ => Ok(OutboxExecution::Queued(existing.status())),
            };
        }

        let (predecessor, term, manager_host, requester_ref, seal) = {
            let kernel = self.kernel()?;
            let authority = kernel.authority(domain)?;
            let caller_role = authority
                .member_role(subject.user)?
                .ok_or(RuleError::NotAuthorized)?;
            if !matches!(caller_role, Role::Owner | Role::Manager { .. }) {
                return Err(RuleError::NotAuthorized.into());
            }
            if authority.is_grant_revoked(grant_id)? {
                return Err(RuleError::InvalidChange.into());
            }
            (
                authority.current_control()?,
                authority.manager()?.term,
                authority.manager()?.host,
                kernel
                    .identity(subject.user)?
                    .current_device(subject.device)?
                    .reference(),
                kernel.current_seal_index(caller, domain)?,
            )
        };

        let request = self.sign_domain_proposal_request(
            subject,
            domain,
            predecessor,
            term,
            requester_ref,
            nonce,
            DomainProposal {
                change: DomainChange::RevokeGrant { grant_id },
                seal: seal.commitment(),
            },
        )?;
        if manager_host == subject {
            let record = self.issue_domain_control_with_stored_key(caller, request, entropy)?;
            let control = DomainControlId::from_object_id(record.object_id());
            if !self
                .kernel()?
                .authority(domain)?
                .is_control_ready(control)?
            {
                self.finish_domain(domain, control, &seal, entropy)?;
            }
            return Ok(OutboxExecution::Executed(record));
        }

        let event = OutboxEvent::Enqueue {
            id,
            requester: subject,
            intent: Box::new(intent),
            nonce,
            request: OutboxRequest::Domain(Box::new(request)),
        };
        self.outbox.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
        Ok(OutboxExecution::Queued(
            self.outbox
                .status(id)
                .ok_or(IntentError::InvalidOutboxOperation)?,
        ))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn execute_or_enqueue_domain_group_member(
        &mut self,
        caller: &Caller,
        id: OperationId,
        domain: AccessDomainId,
        group: GroupId,
        user: UserId,
        active: bool,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let intent = OutboxIntent::DomainSetGroupMember {
            domain,
            group,
            user,
            active,
        };
        if let Some(existing) = self.outbox.get(id) {
            if existing.intent != intent || existing.nonce != nonce || existing.requester != subject
            {
                return Err(IntentError::OutboxOperationConflict);
            }
            return match &existing.phase {
                OutboxPhase::FailedClosed | OutboxPhase::Rejected(_) => {
                    Err(IntentError::OutboxRejected)
                }
                _ => Ok(OutboxExecution::Queued(existing.status())),
            };
        }

        let (predecessor, term, manager_host, requester_ref, seal) = {
            let kernel = self.kernel()?;
            let authority = kernel.authority(domain)?;
            let caller_role = authority
                .member_role(subject.user)?
                .ok_or(RuleError::NotAuthorized)?;
            if !caller_role.is_manager_or_owner() {
                return Err(RuleError::NotAuthorized.into());
            }
            if active && authority.member_role(user)?.is_none() {
                return Err(RuleError::NotAuthorized.into());
            }
            if authority.is_group_member(group, user)? == active {
                return Err(RuleError::InvalidChange.into());
            }
            (
                authority.current_control()?,
                authority.manager()?.term,
                authority.manager()?.host,
                kernel
                    .identity(subject.user)?
                    .current_device(subject.device)?
                    .reference(),
                kernel.current_seal_index(caller, domain)?,
            )
        };

        let request = self.sign_domain_proposal_request(
            subject,
            domain,
            predecessor,
            term,
            requester_ref,
            nonce,
            DomainProposal {
                change: DomainChange::SetGroupMember {
                    group,
                    user,
                    active,
                },
                seal: seal.commitment(),
            },
        )?;
        if manager_host == subject {
            let record = self.issue_domain_control_with_stored_key(caller, request, entropy)?;
            let control = DomainControlId::from_object_id(record.object_id());
            if !self
                .kernel()?
                .authority(domain)?
                .is_control_ready(control)?
            {
                self.finish_domain(domain, control, &seal, entropy)?;
            }
            return Ok(OutboxExecution::Executed(record));
        }

        let event = OutboxEvent::Enqueue {
            id,
            requester: subject,
            intent: Box::new(intent),
            nonce,
            request: OutboxRequest::Domain(Box::new(request)),
        };
        self.outbox.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
        Ok(OutboxExecution::Queued(
            self.outbox
                .status(id)
                .ok_or(IntentError::InvalidOutboxOperation)?,
        ))
    }

    pub fn execute_or_enqueue_domain_revoke_write_grant(
        &mut self,
        caller: &Caller,
        id: OperationId,
        domain: AccessDomainId,
        grant: InvitationId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let intent = OutboxIntent::DomainRevokeWriteGrant { domain, grant };
        if let Some(existing) = self.outbox.get(id) {
            if existing.intent != intent || existing.nonce != nonce || existing.requester != subject
            {
                return Err(IntentError::OutboxOperationConflict);
            }
            return match &existing.phase {
                OutboxPhase::FailedClosed | OutboxPhase::Rejected(_) => {
                    Err(IntentError::OutboxRejected)
                }
                _ => Ok(OutboxExecution::Queued(existing.status())),
            };
        }

        let (predecessor, term, manager_host, requester_ref, seal) = {
            let kernel = self.kernel()?;
            let authority = kernel.authority(domain)?;
            let caller_role = authority
                .member_role(subject.user)?
                .ok_or(RuleError::NotAuthorized)?;
            if !caller_role.is_manager_or_owner() {
                return Err(RuleError::NotAuthorized.into());
            }
            if authority.is_write_grant_revoked(grant)? {
                return Err(RuleError::InvalidChange.into());
            }
            (
                authority.current_control()?,
                authority.manager()?.term,
                authority.manager()?.host,
                kernel
                    .identity(subject.user)?
                    .current_device(subject.device)?
                    .reference(),
                kernel.current_seal_index(caller, domain)?,
            )
        };

        let request = self.sign_domain_proposal_request(
            subject,
            domain,
            predecessor,
            term,
            requester_ref,
            nonce,
            DomainProposal {
                change: DomainChange::RevokeWriteGrant { grant },
                seal: seal.commitment(),
            },
        )?;
        if manager_host == subject {
            let record = self.issue_domain_control_with_stored_key(caller, request, entropy)?;
            let control = DomainControlId::from_object_id(record.object_id());
            if !self
                .kernel()?
                .authority(domain)?
                .is_control_ready(control)?
            {
                self.finish_domain(domain, control, &seal, entropy)?;
            }
            return Ok(OutboxExecution::Executed(record));
        }

        let event = OutboxEvent::Enqueue {
            id,
            requester: subject,
            intent: Box::new(intent),
            nonce,
            request: OutboxRequest::Domain(Box::new(request)),
        };
        self.outbox.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
        Ok(OutboxExecution::Queued(
            self.outbox
                .status(id)
                .ok_or(IntentError::InvalidOutboxOperation)?,
        ))
    }
}
