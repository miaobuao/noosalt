use protocol_crypto::EntropySource;
use protocol_types::control::ControlScope;
use protocol_types::{
    DomainControlId, IdentityProfileId, OperationId, ProtocolProfileId, Subject, UserControlId,
    UserId,
};
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::replication::{ManagementSubmitRequest, ManagementSubmitResponse};
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, ControlEvidence, ControlTransition, RuleError, replay_user_identity};

use super::super::ResourceSession;
use super::{RefreshMode, refresh_domain_for_member, refresh_user_domains_on_local_host};
use crate::IntentError;
use crate::control_evidence::ControlEvidenceKey;
use crate::journal::SessionEvent;
use crate::outbox::{OutboxEvent, OutboxIntent, OutboxPhase, OutboxRequest, OutboxStatus};

impl<R: Repository> ResourceSession<R> {
    /// Rebase/validate an outbox entry against current local kernel state before
    /// sending it to the management host.
    pub fn prepare_outbox_submission(
        &mut self,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<ManagementSubmitRequest>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let entry = self
            .outbox
            .get(id)
            .ok_or(IntentError::UnknownOutboxOperation)?
            .clone();
        if entry.requester != subject {
            return Err(RuleError::WrongSubject.into());
        }
        match &entry.phase {
            OutboxPhase::Completed => return Ok(None),
            OutboxPhase::FailedClosed | OutboxPhase::Rejected(_) => {
                return Err(IntentError::OutboxRejected);
            }
            OutboxPhase::Prepared | OutboxPhase::NeedsResync => {}
        }

        if entry.intent.is_satisfied(&self.kernel, entry.requester) {
            let event = OutboxEvent::Complete { id };
            self.outbox.apply(&event, &self.kernel)?;
            self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
            return Ok(None);
        }

        // Fail closed if this device or its authorizing role was revoked.
        let device_valid = self.kernel.identity(entry.requester.user).and_then(|id| {
            id.current_device(entry.requester.device)
                .map(|d| d.reference())
        });
        let Ok(requester_ref) = device_valid else {
            self.mark_outbox_failed_closed(id, entropy)?;
            return Err(IntentError::OutboxRejected);
        };

        let mut active_request = entry.request.clone();
        match &entry.intent {
            OutboxIntent::UserChanges { changes, .. } => {
                let OutboxRequest::User(stored) = &entry.request else {
                    return Err(IntentError::InvalidOutboxOperation);
                };
                let identity = self.kernel.identity(entry.requester.user)?;
                let head = identity.current_control()?;
                let term = identity.manager()?.term;
                if changes
                    .next_manager
                    .as_ref()
                    .is_some_and(|mgr| Some(mgr.term) != term.checked_add(1))
                {
                    self.mark_outbox_failed_closed(id, entropy)?;
                    return Err(IntentError::OutboxRejected);
                }
                if entry.phase == OutboxPhase::NeedsResync
                    || stored.body.predecessor != head
                    || stored.body.term != term
                    || stored.body.requester != requester_ref
                {
                    let rebased = self.sign_user_changes_request(
                        entry.requester,
                        head,
                        term,
                        requester_ref,
                        entry.nonce,
                        changes.clone(),
                    )?;
                    let event = OutboxEvent::Rebase {
                        id,
                        request: OutboxRequest::User(Box::new(rebased.clone())),
                    };
                    self.outbox.apply(&event, &self.kernel)?;
                    self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
                    active_request = OutboxRequest::User(Box::new(rebased));
                }
            }
            OutboxIntent::DomainMember {
                domain, user, role, ..
            } => {
                let OutboxRequest::Domain(stored) = &entry.request else {
                    return Err(IntentError::InvalidOutboxOperation);
                };
                let (authorized, head, term, seal) = {
                    let authority = self.kernel.authority(*domain)?;
                    let caller_role = authority.member_role(entry.requester.user)?;
                    let old_role = authority.member_role(*user)?;
                    let ok = caller_role.is_some_and(|cr| {
                        old_role.is_none_or(|r| cr.can_manage(r))
                            && role.is_none_or(|r| cr.can_manage(r))
                    }) && old_role != Some(Role::Owner)
                        && *role != Some(Role::Owner);
                    let seal = self.kernel.current_seal_index(caller, *domain)?;
                    (
                        ok,
                        authority.current_control()?,
                        authority.manager()?.term,
                        seal,
                    )
                };
                if !authorized {
                    self.mark_outbox_failed_closed(id, entropy)?;
                    return Err(IntentError::OutboxRejected);
                }
                if entry.phase == OutboxPhase::NeedsResync
                    || stored.body.predecessor != head
                    || stored.body.term != term
                    || stored.body.requester != requester_ref
                    || stored.body.action.seal != seal.commitment()
                {
                    let rebased = self.sign_domain_proposal_request(
                        entry.requester,
                        *domain,
                        head,
                        term,
                        requester_ref,
                        entry.nonce,
                        DomainProposal {
                            change: DomainChange::SetMember {
                                user: *user,
                                role: *role,
                            },
                            seal: seal.commitment(),
                        },
                    )?;
                    let event = OutboxEvent::Rebase {
                        id,
                        request: OutboxRequest::Domain(Box::new(rebased.clone())),
                    };
                    self.outbox.apply(&event, &self.kernel)?;
                    self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
                    active_request = OutboxRequest::Domain(Box::new(rebased));
                }
            }
            OutboxIntent::DomainSeal { domain } => {
                let OutboxRequest::Domain(stored) = &entry.request else {
                    return Err(IntentError::InvalidOutboxOperation);
                };
                let (authorized, head, term, seal) = {
                    let authority = self.kernel.authority(*domain)?;
                    let ok = authority.can_edit(entry.requester.user).is_ok();
                    let seal = self.kernel.current_seal_index(caller, *domain)?;
                    (
                        ok,
                        authority.current_control()?,
                        authority.manager()?.term,
                        seal,
                    )
                };
                if !authorized || seal.claims().is_empty() {
                    self.mark_outbox_failed_closed(id, entropy)?;
                    return Err(IntentError::OutboxRejected);
                }
                if entry.phase == OutboxPhase::NeedsResync
                    || stored.body.predecessor != head
                    || stored.body.term != term
                    || stored.body.requester != requester_ref
                    || stored.body.action.seal != seal.commitment()
                {
                    let rebased = self.sign_domain_proposal_request(
                        entry.requester,
                        *domain,
                        head,
                        term,
                        requester_ref,
                        entry.nonce,
                        DomainProposal {
                            change: DomainChange::Seal,
                            seal: seal.commitment(),
                        },
                    )?;
                    let event = OutboxEvent::Rebase {
                        id,
                        request: OutboxRequest::Domain(Box::new(rebased.clone())),
                    };
                    self.outbox.apply(&event, &self.kernel)?;
                    self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
                    active_request = OutboxRequest::Domain(Box::new(rebased));
                }
            }
            OutboxIntent::DomainGrantAdmission {
                domain,
                grant,
                user,
                ..
            } => {
                let OutboxRequest::Domain(stored) = &entry.request else {
                    return Err(IntentError::InvalidOutboxOperation);
                };
                let Some(admit) = grant.admit_member() else {
                    self.mark_outbox_failed_closed(id, entropy)?;
                    return Err(IntentError::OutboxRejected);
                };
                let (authorized, head, term, seal) = {
                    let authority = self.kernel.authority(*domain)?;
                    let caller_role = authority.member_role(entry.requester.user)?;
                    let issuer_role = authority.member_role(grant.issuer.subject.user)?;
                    let issuer_dev_ok = self
                        .kernel
                        .identity(grant.issuer.subject.user)
                        .and_then(|id| id.current_device(grant.issuer.subject.device))
                        .is_ok();
                    let uses_ok = admit
                        .audience
                        .max_uses()
                        .is_none_or(|m| authority.grant_use_count(grant.grant_id).unwrap_or(0) < m);
                    let ok = caller_role
                        .is_some_and(|cr| matches!(cr, Role::Owner | Role::Manager { .. }))
                        && issuer_role.is_some_and(|ir| ir.can_manage(admit.role))
                        && issuer_dev_ok
                        && !authority.is_grant_revoked(grant.grant_id).unwrap_or(true)
                        && uses_ok
                        && authority.member_role(*user)?.is_none();
                    let seal = self.kernel.current_seal_index(caller, *domain)?;
                    (
                        ok,
                        authority.current_control()?,
                        authority.manager()?.term,
                        seal,
                    )
                };
                if !authorized {
                    self.mark_outbox_failed_closed(id, entropy)?;
                    return Err(IntentError::OutboxRejected);
                }
                if entry.phase == OutboxPhase::NeedsResync
                    || stored.body.predecessor != head
                    || stored.body.term != term
                    || stored.body.requester != requester_ref
                    || stored.body.action.seal != seal.commitment()
                {
                    let phase_grant = self.build_optional_phase_access_grant(
                        caller,
                        *domain,
                        *user,
                        admit.include_history,
                        entry.nonce,
                        entropy,
                    )?;
                    let rebased = self.sign_domain_proposal_request(
                        entry.requester,
                        *domain,
                        head,
                        term,
                        requester_ref,
                        entry.nonce,
                        DomainProposal {
                            change: DomainChange::AdmitMemberWithGrant {
                                grant: Box::new((**grant).clone()),
                                user: *user,
                                phase_grant,
                            },
                            seal: seal.commitment(),
                        },
                    )?;
                    let event = OutboxEvent::Rebase {
                        id,
                        request: OutboxRequest::Domain(Box::new(rebased.clone())),
                    };
                    self.outbox.apply(&event, &self.kernel)?;
                    self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
                    active_request = OutboxRequest::Domain(Box::new(rebased));
                }
            }
            OutboxIntent::DomainRevokeGrant { domain, grant_id } => {
                let OutboxRequest::Domain(stored) = &entry.request else {
                    return Err(IntentError::InvalidOutboxOperation);
                };
                let (authorized, head, term, seal) = {
                    let authority = self.kernel.authority(*domain)?;
                    let caller_role = authority.member_role(entry.requester.user)?;
                    let ok = caller_role
                        .is_some_and(|cr| matches!(cr, Role::Owner | Role::Manager { .. }))
                        && !authority.is_grant_revoked(*grant_id).unwrap_or(true);
                    let seal = self.kernel.current_seal_index(caller, *domain)?;
                    (
                        ok,
                        authority.current_control()?,
                        authority.manager()?.term,
                        seal,
                    )
                };
                if !authorized {
                    self.mark_outbox_failed_closed(id, entropy)?;
                    return Err(IntentError::OutboxRejected);
                }
                if entry.phase == OutboxPhase::NeedsResync
                    || stored.body.predecessor != head
                    || stored.body.term != term
                    || stored.body.requester != requester_ref
                    || stored.body.action.seal != seal.commitment()
                {
                    let rebased = self.sign_domain_proposal_request(
                        entry.requester,
                        *domain,
                        head,
                        term,
                        requester_ref,
                        entry.nonce,
                        DomainProposal {
                            change: DomainChange::RevokeGrant {
                                grant_id: *grant_id,
                            },
                            seal: seal.commitment(),
                        },
                    )?;
                    let event = OutboxEvent::Rebase {
                        id,
                        request: OutboxRequest::Domain(Box::new(rebased.clone())),
                    };
                    self.outbox.apply(&event, &self.kernel)?;
                    self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
                    active_request = OutboxRequest::Domain(Box::new(rebased));
                }
            }
            OutboxIntent::DomainSetGroupMember {
                domain,
                group,
                user,
                active,
            } => {
                let OutboxRequest::Domain(stored) = &entry.request else {
                    return Err(IntentError::InvalidOutboxOperation);
                };
                let (authorized, head, term, seal) = {
                    let authority = self.kernel.authority(*domain)?;
                    let caller_ok = authority
                        .member_role(entry.requester.user)?
                        .is_some_and(|cr| cr.is_manager_or_owner());
                    let member_ok = !*active || authority.member_role(*user)?.is_some();
                    let ok = caller_ok
                        && member_ok
                        && authority.is_group_member(*group, *user)? != *active;
                    let seal = self.kernel.current_seal_index(caller, *domain)?;
                    (
                        ok,
                        authority.current_control()?,
                        authority.manager()?.term,
                        seal,
                    )
                };
                if !authorized {
                    self.mark_outbox_failed_closed(id, entropy)?;
                    return Err(IntentError::OutboxRejected);
                }
                if entry.phase == OutboxPhase::NeedsResync
                    || stored.body.predecessor != head
                    || stored.body.term != term
                    || stored.body.requester != requester_ref
                    || stored.body.action.seal != seal.commitment()
                {
                    let rebased = self.sign_domain_proposal_request(
                        entry.requester,
                        *domain,
                        head,
                        term,
                        requester_ref,
                        entry.nonce,
                        DomainProposal {
                            change: DomainChange::SetGroupMember {
                                group: *group,
                                user: *user,
                                active: *active,
                            },
                            seal: seal.commitment(),
                        },
                    )?;
                    let event = OutboxEvent::Rebase {
                        id,
                        request: OutboxRequest::Domain(Box::new(rebased.clone())),
                    };
                    self.outbox.apply(&event, &self.kernel)?;
                    self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
                    active_request = OutboxRequest::Domain(Box::new(rebased));
                }
            }
            OutboxIntent::DomainRevokeWriteGrant { domain, grant } => {
                let OutboxRequest::Domain(stored) = &entry.request else {
                    return Err(IntentError::InvalidOutboxOperation);
                };
                let (authorized, head, term, seal) = {
                    let authority = self.kernel.authority(*domain)?;
                    let caller_ok = authority
                        .member_role(entry.requester.user)?
                        .is_some_and(|cr| cr.is_manager_or_owner());
                    let ok = caller_ok && !authority.is_write_grant_revoked(*grant)?;
                    let seal = self.kernel.current_seal_index(caller, *domain)?;
                    (
                        ok,
                        authority.current_control()?,
                        authority.manager()?.term,
                        seal,
                    )
                };
                if !authorized {
                    self.mark_outbox_failed_closed(id, entropy)?;
                    return Err(IntentError::OutboxRejected);
                }
                if entry.phase == OutboxPhase::NeedsResync
                    || stored.body.predecessor != head
                    || stored.body.term != term
                    || stored.body.requester != requester_ref
                    || stored.body.action.seal != seal.commitment()
                {
                    let rebased = self.sign_domain_proposal_request(
                        entry.requester,
                        *domain,
                        head,
                        term,
                        requester_ref,
                        entry.nonce,
                        DomainProposal {
                            change: DomainChange::RevokeWriteGrant { grant: *grant },
                            seal: seal.commitment(),
                        },
                    )?;
                    let event = OutboxEvent::Rebase {
                        id,
                        request: OutboxRequest::Domain(Box::new(rebased.clone())),
                    };
                    self.outbox.apply(&event, &self.kernel)?;
                    self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
                    active_request = OutboxRequest::Domain(Box::new(rebased));
                }
            }
        }

        match (&entry.intent, active_request) {
            (OutboxIntent::UserChanges { .. }, OutboxRequest::User(request)) => {
                Ok(Some(ManagementSubmitRequest::User(request)))
            }
            (
                OutboxIntent::DomainMember {
                    user,
                    role,
                    grant_prior_history,
                    ..
                },
                OutboxRequest::Domain(request),
            ) => {
                let user_controls = if role.is_some() {
                    let head = self.kernel.identity(*user)?.current_control()?;
                    self.local_control_evidence_closure([ControlEvidenceKey::User(*user, head)])?
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                Ok(Some(ManagementSubmitRequest::Domain {
                    request,
                    user_controls,
                    grant_prior_history: *grant_prior_history,
                }))
            }
            (OutboxIntent::DomainSeal { .. }, OutboxRequest::Domain(request)) => {
                Ok(Some(ManagementSubmitRequest::Domain {
                    request,
                    user_controls: Vec::new(),
                    grant_prior_history: false,
                }))
            }
            (
                OutboxIntent::DomainGrantAdmission { grant, user, .. },
                OutboxRequest::Domain(request),
            ) => {
                let mut user_controls = Vec::new();
                if let Ok(head) = self
                    .kernel
                    .identity(*user)
                    .and_then(|id| id.current_control())
                    && let Some(ev) = self
                        .local_control_evidence_closure([ControlEvidenceKey::User(*user, head)])?
                {
                    user_controls.extend(ev);
                }
                let issuer_user = grant.issuer.subject.user;
                if issuer_user != *user
                    && let Ok(head) = self
                        .kernel
                        .identity(issuer_user)
                        .and_then(|id| id.current_control())
                    && let Some(ev) =
                        self.local_control_evidence_closure([ControlEvidenceKey::User(
                            issuer_user,
                            head,
                        )])?
                {
                    user_controls.extend(ev);
                }
                let include_history = grant
                    .admit_member()
                    .is_some_and(|admit| admit.include_history);
                Ok(Some(ManagementSubmitRequest::Domain {
                    request,
                    user_controls,
                    grant_prior_history: include_history,
                }))
            }
            (
                OutboxIntent::DomainRevokeGrant { .. }
                | OutboxIntent::DomainSetGroupMember { .. }
                | OutboxIntent::DomainRevokeWriteGrant { .. },
                OutboxRequest::Domain(request),
            ) => Ok(Some(ManagementSubmitRequest::Domain {
                request,
                user_controls: Vec::new(),
                grant_prior_history: false,
            })),
            _ => Err(IntentError::InvalidOutboxOperation),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn receive_management_request(
        &mut self,
        caller: &Caller,
        session: &replica_kernel::DeviceSession,
        connection: &replica_kernel::replication::AuthenticatedConnection,
        expected_identity_profile: IdentityProfileId,
        default_protocol_profile: ProtocolProfileId,
        request: ManagementSubmitRequest,
        now_unix_secs: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<ManagementSubmitResponse, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let scope = match &request {
            ManagementSubmitRequest::User(req) => req.body.scope,
            ManagementSubmitRequest::Domain { request, .. } => request.body.scope,
        };
        let peer = self
            .kernel()?
            .check_replica_management_scope(session, connection, scope)?;

        self.receive_management_request_for_peer(
            caller,
            peer,
            expected_identity_profile,
            default_protocol_profile,
            request,
            now_unix_secs,
            entropy,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn receive_domain_management_request_from_verified_peer(
        &mut self,
        caller: &Caller,
        peer: Subject,
        expected_identity_profile: IdentityProfileId,
        default_protocol_profile: ProtocolProfileId,
        request: ManagementSubmitRequest,
        now_unix_secs: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<ManagementSubmitResponse, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let domain = match &request {
            ManagementSubmitRequest::Domain { request, .. }
                if request.body.requester.subject == peer =>
            {
                let ControlScope::Domain(domain) = request.body.scope else {
                    return Ok(ManagementSubmitResponse::Rejected);
                };
                domain
            }
            _ => return Ok(ManagementSubmitResponse::Rejected),
        };
        let peer_ok = {
            let kernel = self.kernel()?;
            kernel
                .identity(peer.user)
                .and_then(|id| id.current_device(peer.device))
                .is_ok()
                && kernel
                    .authority(domain)
                    .and_then(|auth| auth.can_read_content(peer.user))
                    .is_ok()
        };
        if !peer_ok {
            return Ok(ManagementSubmitResponse::Rejected);
        }
        self.receive_management_request_for_peer(
            caller,
            peer,
            expected_identity_profile,
            default_protocol_profile,
            request,
            now_unix_secs,
            entropy,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    fn receive_management_request_for_peer(
        &mut self,
        caller: &Caller,
        peer: Subject,
        expected_identity_profile: IdentityProfileId,
        default_protocol_profile: ProtocolProfileId,
        request: ManagementSubmitRequest,
        now_unix_secs: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<ManagementSubmitResponse, IntentError> {
        let caller_subject = self.kernel()?.caller_subject(caller)?;

        match request {
            ManagementSubmitRequest::User(req) => {
                let ControlScope::User(user) = req.body.scope else {
                    return Ok(ManagementSubmitResponse::Rejected);
                };
                if peer.user != user || req.body.requester.subject != peer {
                    return Ok(ManagementSubmitResponse::Rejected);
                }
                let (host, term, head) = {
                    let identity = self.kernel()?.identity(user)?;
                    (
                        identity.manager()?.host,
                        identity.manager()?.term,
                        identity.current_control()?,
                    )
                };
                if host != caller_subject {
                    return Ok(ManagementSubmitResponse::NotHost { host, term });
                }
                if req.body.predecessor != head || req.body.term != term {
                    return Ok(ManagementSubmitResponse::StaleUser { head, term });
                }
                match self.issue_user_control_with_stored_key(caller, *req, entropy) {
                    Ok(record) => {
                        refresh_user_domains_on_local_host(
                            self,
                            caller,
                            user,
                            default_protocol_profile,
                            !record.request.body.action.enroll.is_empty(),
                            record.object_id(),
                            entropy,
                        )?;
                        Ok(ManagementSubmitResponse::AcceptedUser(Box::new(record)))
                    }
                    Err(
                        IntentError::ManagementConflict
                        | IntentError::Rule(
                            RuleError::MissingControl(_)
                            | RuleError::WrongTerm
                            | RuleError::StaleGeneration,
                        ),
                    ) => {
                        let identity = self.kernel()?.identity(user)?;
                        Ok(ManagementSubmitResponse::StaleUser {
                            head: identity.current_control()?,
                            term: identity.manager()?.term,
                        })
                    }
                    Err(IntentError::Rule(
                        RuleError::DeviceRetired
                        | RuleError::NotAuthorized
                        | RuleError::InvalidChange
                        | RuleError::DuplicateDevice
                        | RuleError::WrongSubject
                        | RuleError::WrongScope,
                    )) => Ok(ManagementSubmitResponse::Rejected),
                    Err(error) => Err(error),
                }
            }
            ManagementSubmitRequest::Domain {
                request,
                user_controls,
                grant_prior_history,
            } => {
                let ControlScope::Domain(domain) = request.body.scope else {
                    return Ok(ManagementSubmitResponse::Rejected);
                };
                if request.body.requester.subject != peer {
                    return Ok(ManagementSubmitResponse::Rejected);
                }
                let (host, term, head) = {
                    let authority = self.kernel()?.authority(domain)?;
                    (
                        authority.manager()?.host,
                        authority.manager()?.term,
                        authority.current_control()?,
                    )
                };
                if host != caller_subject {
                    return Ok(ManagementSubmitResponse::NotHost { host, term });
                }
                match &request.body.action.change {
                    DomainChange::SetMember { user, role } => {
                        if role.is_some() && !user_controls.is_empty() {
                            if replay_user_identity(
                                &user_controls,
                                *user,
                                expected_identity_profile,
                            )
                            .is_err()
                            {
                                return Ok(ManagementSubmitResponse::Rejected);
                            }
                            self.apply_verified_user_controls(
                                *user,
                                expected_identity_profile,
                                &user_controls,
                                entropy,
                            )?;
                        }
                    }
                    DomainChange::AdmitMemberWithGrant { grant, user, .. } => {
                        if grant
                            .expires_at_unix_secs
                            .is_some_and(|exp| now_unix_secs > exp)
                        {
                            return Ok(ManagementSubmitResponse::Rejected);
                        }
                        if !user_controls.is_empty() {
                            let target_controls = filter_user_controls(&user_controls, *user);
                            if !target_controls.is_empty() {
                                if replay_user_identity(
                                    &target_controls,
                                    *user,
                                    expected_identity_profile,
                                )
                                .is_err()
                                {
                                    return Ok(ManagementSubmitResponse::Rejected);
                                }
                                self.apply_verified_user_controls(
                                    *user,
                                    expected_identity_profile,
                                    &target_controls,
                                    entropy,
                                )?;
                            }
                            let issuer_user = grant.issuer.subject.user;
                            if issuer_user != *user {
                                let issuer_controls =
                                    filter_user_controls(&user_controls, issuer_user);
                                if !issuer_controls.is_empty()
                                    && replay_user_identity(
                                        &issuer_controls,
                                        issuer_user,
                                        expected_identity_profile,
                                    )
                                    .is_ok()
                                {
                                    self.apply_verified_user_controls(
                                        issuer_user,
                                        expected_identity_profile,
                                        &issuer_controls,
                                        entropy,
                                    )?;
                                }
                            }
                        }
                    }
                    DomainChange::Seal
                    | DomainChange::RevokeGrant { .. }
                    | DomainChange::SetGroupMember { .. }
                    | DomainChange::RevokeWriteGrant { .. } => {}
                    _ => return Ok(ManagementSubmitResponse::Rejected),
                }
                if request.body.predecessor != head || request.body.term != term {
                    return Ok(ManagementSubmitResponse::StaleDomain { head, term });
                }
                match self.issue_domain_control_with_stored_key(caller, *request, entropy) {
                    Ok(record) => {
                        let control = DomainControlId::from_object_id(record.object_id());
                        if !self
                            .kernel()?
                            .authority(domain)?
                            .is_control_ready(control)?
                        {
                            let seal = self.kernel()?.seal_index_for(
                                caller,
                                domain,
                                record.request.body.predecessor,
                            )?;
                            if seal.commitment() == record.request.body.action.seal {
                                self.finish_domain(domain, control, &seal, entropy)?;
                            }
                        }
                        match &record.request.body.action.change {
                            DomainChange::SetMember { user, role } => {
                                let mode = match role {
                                    Some(_) => RefreshMode::MemberActive {
                                        grant_prior_history,
                                    },
                                    None => RefreshMode::MemberRemoved,
                                };
                                refresh_domain_for_member(
                                    self,
                                    caller,
                                    domain,
                                    default_protocol_profile,
                                    *user,
                                    mode,
                                    record.object_id(),
                                    entropy,
                                )?;
                            }
                            DomainChange::AdmitMemberWithGrant { grant, user, .. } => {
                                let include_history = grant
                                    .admit_member()
                                    .is_some_and(|admit| admit.include_history);
                                refresh_domain_for_member(
                                    self,
                                    caller,
                                    domain,
                                    default_protocol_profile,
                                    *user,
                                    RefreshMode::MemberActive {
                                        grant_prior_history: include_history || grant_prior_history,
                                    },
                                    record.object_id(),
                                    entropy,
                                )?;
                            }
                            _ => {}
                        }
                        Ok(ManagementSubmitResponse::AcceptedDomain(Box::new(record)))
                    }
                    Err(
                        IntentError::ManagementConflict
                        | IntentError::Rule(
                            RuleError::MissingControl(_)
                            | RuleError::WrongTerm
                            | RuleError::WaitingSeal
                            | RuleError::StaleGeneration,
                        ),
                    ) => {
                        let authority = self.kernel()?.authority(domain)?;
                        Ok(ManagementSubmitResponse::StaleDomain {
                            head: authority.current_control()?,
                            term: authority.manager()?.term,
                        })
                    }
                    Err(IntentError::Rule(
                        RuleError::DeviceRetired
                        | RuleError::NotAuthorized
                        | RuleError::InvalidChange
                        | RuleError::WrongSubject
                        | RuleError::WrongScope,
                    )) => Ok(ManagementSubmitResponse::Rejected),
                    Err(error) => Err(error),
                }
            }
        }
    }

    pub fn apply_outbox_response(
        &mut self,
        caller: &Caller,
        id: OperationId,
        response: ManagementSubmitResponse,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxStatus, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let entry = self
            .outbox
            .get(id)
            .ok_or(IntentError::UnknownOutboxOperation)?
            .clone();
        if entry.requester != subject {
            return Err(RuleError::WrongSubject.into());
        }
        match response {
            ManagementSubmitResponse::AcceptedUser(record) => {
                let OutboxRequest::User(expected_req) = &entry.request else {
                    return Err(IntentError::InvalidManagementResult);
                };
                if &record.request != expected_req.as_ref() {
                    return Err(IntentError::InvalidManagementResult);
                }
                let ControlScope::User(user) = record.request.body.scope else {
                    return Err(IntentError::InvalidManagementResult);
                };
                let ctrl_id = UserControlId::from_object_id(record.object_id());
                if !self.kernel()?.identity(user)?.has_control(ctrl_id) {
                    self.apply_control(ControlTransition::ObserveUser(record), entropy)?;
                }
                let event = OutboxEvent::Complete { id };
                self.outbox.apply(&event, &self.kernel)?;
                self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
            }
            ManagementSubmitResponse::AcceptedDomain(record) => {
                let OutboxRequest::Domain(expected_req) = &entry.request else {
                    return Err(IntentError::InvalidManagementResult);
                };
                if &record.request != expected_req.as_ref() {
                    return Err(IntentError::InvalidManagementResult);
                }
                let ControlScope::Domain(domain) = record.request.body.scope else {
                    return Err(IntentError::InvalidManagementResult);
                };
                let ctrl_id = DomainControlId::from_object_id(record.object_id());
                let predecessor = record.request.body.predecessor;
                let expected_seal = record.request.body.action.seal;
                if !self.kernel()?.authority(domain)?.has_control(ctrl_id) {
                    self.apply_control(ControlTransition::ObserveDomain(record), entropy)?;
                }
                if !self
                    .kernel()?
                    .authority(domain)?
                    .is_control_ready(ctrl_id)?
                    && let Ok(seal) = self.kernel()?.seal_index_for(caller, domain, predecessor)
                    && seal.commitment() == expected_seal
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "opportunistic local seal finalization; anti-entropy retries if prerequisites are not yet ready"
                    )]
                    let _ = self.finish_domain(domain, ctrl_id, &seal, entropy);
                }
                let event = OutboxEvent::Complete { id };
                self.outbox.apply(&event, &self.kernel)?;
                self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
            }
            ManagementSubmitResponse::StaleUser { .. }
            | ManagementSubmitResponse::StaleDomain { .. }
            | ManagementSubmitResponse::NotHost { .. } => {
                if entry.phase != OutboxPhase::NeedsResync {
                    let event = OutboxEvent::MarkNeedsResync { id };
                    self.outbox.apply(&event, &self.kernel)?;
                    self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
                }
            }
            ManagementSubmitResponse::Rejected => {
                self.mark_outbox_failed_closed(id, entropy)?;
            }
        }
        self.outbox
            .status(id)
            .ok_or(IntentError::InvalidOutboxOperation)
    }

    pub(crate) fn apply_verified_user_controls(
        &mut self,
        user: UserId,
        expected_profile: IdentityProfileId,
        controls: &[replica_kernel::ControlEvidence],
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        for evidence in controls {
            let transition = match evidence {
                replica_kernel::ControlEvidence::UserGenesis(genesis)
                    if self.kernel()?.identity(genesis.user).is_err() =>
                {
                    if genesis.user != user || genesis.profile != expected_profile {
                        return Err(RuleError::WrongScope.into());
                    }
                    Some(ControlTransition::InitializeUser {
                        genesis: genesis.clone(),
                        expected_user: user,
                        expected_profile,
                    })
                }
                replica_kernel::ControlEvidence::UserControl(record)
                    if self.kernel()?.identity(user).is_ok_and(|id| {
                        !id.has_control(UserControlId::from_object_id(record.object_id()))
                    }) =>
                {
                    Some(ControlTransition::ObserveUser(record.clone()))
                }
                replica_kernel::ControlEvidence::UserRecovery(recovery)
                    if self
                        .kernel()?
                        .identity(user)
                        .is_ok_and(|id| !id.has_control(recovery.id())) =>
                {
                    Some(ControlTransition::RecoverUser(recovery.clone()))
                }
                _ => None,
            };
            if let Some(transition) = transition {
                self.apply_control(transition, entropy)?;
            }
        }
        Ok(())
    }
}

fn filter_user_controls(controls: &[ControlEvidence], target: UserId) -> Vec<ControlEvidence> {
    controls
        .iter()
        .filter(|ev| match ev {
            ControlEvidence::UserGenesis(g) => g.user == target,
            ControlEvidence::UserControl(r) => r.request.body.scope == ControlScope::User(target),
            ControlEvidence::UserRecovery(r) => r.user == target,
            _ => false,
        })
        .cloned()
        .collect()
}
