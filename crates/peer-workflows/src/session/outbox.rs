use protocol_crypto::EntropySource;
use protocol_types::control::ControlScope;
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, IdentityProfileId, IntentNonce, InvitationId,
    ObjectId, OperationId, ProtocolProfileId, UserControlId, UserId,
};
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::keys::PhaseAccessGrant;
use replica_kernel::replication::{ManagementSubmitRequest, ManagementSubmitResponse};
use replica_kernel::repository::Repository;
use replica_kernel::{
    Caller, ControlEvidence, ControlRecord, ControlStatus, ControlTransition, Request, RuleError,
    SignedGrantV1, SignedRequest, Subject, replay_user_identity,
};

use super::ResourceSession;
use crate::control_evidence::ControlEvidenceKey;
use crate::domain_index::StoredDomainIndexKey;
use crate::journal::SessionEvent;
use crate::outbox::{
    OutboxEvent, OutboxExecution, OutboxIntent, OutboxPhase, OutboxRequest, OutboxStatus,
};
use crate::secrets::StoredPhaseSecret;
use crate::{DomainRotationIntent, HistoryKeyGrantIntent, IntentError};

pub(crate) enum RefreshMode {
    MemberActive { grant_prior_history: bool },
    MemberRemoved,
}

fn derive_id(
    label: &str,
    trigger: ObjectId,
    domain: AccessDomainId,
    policy: Option<DomainControlId>,
    user: UserId,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(label.as_bytes());
    hasher.update(trigger.as_bytes());
    hasher.update(domain.as_bytes());
    if let Some(policy) = policy {
        hasher.update(policy.object_id().as_bytes());
    }
    hasher.update(user.as_bytes());
    *hasher.finalize().as_bytes()
}

#[expect(clippy::too_many_arguments)]
pub(crate) fn refresh_domain_for_member<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    domain: AccessDomainId,
    profile: ProtocolProfileId,
    target_user: UserId,
    mode: RefreshMode,
    trigger: ObjectId,
    entropy: &mut impl EntropySource,
) -> Result<(), IntentError> {
    let caller_subject = session.kernel()?.caller_subject(caller)?;
    let (status, manager_host, target_is_member, target_user_control) = {
        let kernel = session.kernel()?;
        let authority = kernel.authority(domain)?;
        let user_ctrl = match &mode {
            RefreshMode::MemberActive { .. } => {
                Some(kernel.identity(target_user)?.current_control()?)
            }
            RefreshMode::MemberRemoved => None,
        };
        (
            authority.status(),
            authority.manager()?.host,
            authority.member_role(target_user)?.is_some(),
            user_ctrl,
        )
    };
    if status != ControlStatus::Ready || manager_host != caller_subject {
        return Ok(());
    }
    match &mode {
        RefreshMode::MemberActive { .. } if !target_is_member => {
            return Ok(());
        }
        RefreshMode::MemberRemoved if target_is_member => {
            return Ok(());
        }
        _ => {}
    }

    // Rotate current phase FIRST so any previously-current phase is closed
    // before planning prior-history grants, and all current devices receive
    // fresh phase + DomainIndexKey envelopes.
    let needs_rotate = match (&mode, target_user_control) {
        (RefreshMode::MemberActive { .. }, Some(user_ctrl)) => !session
            .kernel()?
            .authority(domain)?
            .current_phase_includes_user_control(target_user, user_ctrl),
        (RefreshMode::MemberRemoved, _) => !session
            .kernel()?
            .authority(domain)?
            .current_phase_excludes_user(target_user),
        _ => true,
    };
    if needs_rotate {
        let mut granted_phase_access = false;
        if matches!(mode, RefreshMode::MemberActive { .. })
            && session
                .kernel()?
                .open_phase_secret_handle(caller, domain)
                .is_ok()
        {
            let grant_nonce = IntentNonce::from_bytes(derive_id(
                "noosalt-refresh-phase-grant-v1",
                trigger,
                domain,
                None,
                target_user,
            ));
            if let Some(grant) = session.build_optional_phase_access_grant(
                caller,
                domain,
                target_user,
                true,
                grant_nonce,
                entropy,
            )? {
                let (predecessor, term, requester_ref, seal) = {
                    let kernel = session.kernel()?;
                    let authority = kernel.authority(domain)?;
                    (
                        authority.current_control()?,
                        authority.manager()?.term,
                        kernel
                            .identity(caller_subject.user)?
                            .current_device(caller_subject.device)?
                            .reference(),
                        kernel.current_seal_index(caller, domain)?,
                    )
                };
                let request = session.sign_domain_proposal_request(
                    caller_subject,
                    domain,
                    predecessor,
                    term,
                    requester_ref,
                    grant_nonce,
                    DomainProposal {
                        change: DomainChange::GrantPhaseAccess { grant },
                        seal: seal.commitment(),
                    },
                )?;
                let record =
                    session.issue_domain_control_with_stored_key(caller, request, entropy)?;
                let control = DomainControlId::from_object_id(record.object_id());
                if !session
                    .kernel()?
                    .authority(domain)?
                    .is_control_ready(control)?
                {
                    session.finish_domain(domain, control, &seal, entropy)?;
                }
                granted_phase_access = true;
            }
        }
        if !granted_phase_access {
            let rotate_op = OperationId::from_bytes(derive_id(
                "noosalt-refresh-rotate-op-v1",
                trigger,
                domain,
                None,
                target_user,
            ));
            let rotate_nonce = IntentNonce::from_bytes(derive_id(
                "noosalt-refresh-rotate-nonce-v1",
                trigger,
                domain,
                None,
                target_user,
            ));
            if session.domain_rotation_status(caller, rotate_op).is_err() {
                let kernel = session.kernel()?;
                let authority = kernel.authority(domain)?;
                let base = authority.current_control()?;
                let seal = kernel.current_seal_index(caller, domain)?;
                session.prepare_domain_rotation_with_stored_key(
                    caller,
                    rotate_op,
                    DomainRotationIntent {
                        domain,
                        base,
                        profile,
                        nonce: rotate_nonce,
                        seal,
                    },
                    entropy,
                )?;
            }
            let target_phase = session.domain_rotation_status(caller, rotate_op)?.phase;
            match session.advance_domain_rotation_with_stored_keys(caller, rotate_op, entropy) {
                Ok(_) => {}
                Err(IntentError::Rule(RuleError::StaleGeneration))
                    if session
                        .kernel()?
                        .authority(domain)?
                        .qualified_phase()
                        .is_ok_and(|p| p >= target_phase)
                        && session.open_crypto_ready(caller, domain).is_ok() => {}
                Err(error) => return Err(error),
            }
        }
    }

    if let (
        RefreshMode::MemberActive {
            grant_prior_history: true,
        },
        Some(user_ctrl),
    ) = (mode, target_user_control)
    {
        let policies = session
            .kernel()?
            .authority(domain)?
            .selected_phase_key_policies()?;
        if let Some((_, prior_policies)) = policies.split_last() {
            for policy in prior_policies.iter().copied() {
                if session
                    .kernel()?
                    .authority(domain)?
                    .has_settled_history_grant(policy, target_user, user_ctrl)
                {
                    continue;
                }
                let grant_op = OperationId::from_bytes(derive_id(
                    "noosalt-refresh-grant-op-v1",
                    trigger,
                    domain,
                    Some(policy),
                    target_user,
                ));
                let grant_nonce = IntentNonce::from_bytes(derive_id(
                    "noosalt-refresh-grant-nonce-v1",
                    trigger,
                    domain,
                    Some(policy),
                    target_user,
                ));
                if session.history_key_grant_status(caller, grant_op).is_err() {
                    let targets = CanonicalSet::new(vec![target_user]);
                    let plan = match session.kernel()?.plan_history_key_grant(
                        caller,
                        domain,
                        policy,
                        &targets,
                        grant_nonce,
                    ) {
                        Ok(plan) => plan,
                        Err(RuleError::NotAuthorized | RuleError::WaitingKeys) => continue,
                        Err(error) => return Err(error.into()),
                    };
                    let seal = session.kernel()?.current_seal_index(caller, domain)?;
                    match session.prepare_history_key_grant_with_stored_keys(
                        caller,
                        grant_op,
                        HistoryKeyGrantIntent { plan, seal },
                        entropy,
                    ) {
                        Ok(_) => {}
                        Err(IntentError::UnknownPhaseSecret) => continue,
                        Err(error) => return Err(error),
                    }
                }
                let grant_status = session.history_key_grant_status(caller, grant_op)?;
                match session.advance_history_key_grant_with_stored_key(caller, grant_op, entropy) {
                    Ok(_) => {}
                    Err(IntentError::Rule(RuleError::StaleGeneration))
                        if session
                            .kernel()?
                            .authority(domain)?
                            .has_settled_history_grant(policy, target_user, user_ctrl)
                            || session.kernel()?.authority(domain)?.current_control()?
                                != grant_status.base => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn refresh_user_domains_on_local_host<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    target_user: UserId,
    profile: ProtocolProfileId,
    grant_prior_history: bool,
    trigger: ObjectId,
    entropy: &mut impl EntropySource,
) -> Result<(), IntentError> {
    let domain_ids = session.kernel()?.domain_ids();
    for domain in domain_ids {
        let has_phases = session.kernel()?.authority(domain).is_ok_and(|auth| {
            !auth
                .selected_phase_key_policies()
                .unwrap_or_default()
                .is_empty()
        });
        if !has_phases {
            continue;
        }
        refresh_domain_for_member(
            session,
            caller,
            domain,
            profile,
            target_user,
            RefreshMode::MemberActive {
                grant_prior_history,
            },
            trigger,
            entropy,
        )?;
    }
    Ok(())
}

impl<R: Repository> ResourceSession<R> {
    pub fn outbox_status(
        &self,
        caller: &Caller,
        id: OperationId,
    ) -> Result<OutboxStatus, IntentError> {
        self.kernel()?.caller_subject(caller)?;
        self.outbox
            .status(id)
            .ok_or(IntentError::UnknownOutboxOperation)
    }

    pub fn outbox_entry_status(
        &self,
        id: OperationId,
    ) -> Result<Option<OutboxStatus>, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        Ok(self.outbox.status(id))
    }

    /// Reconcile pending outbox entries after syncing new control history,
    /// completing satisfied intents and failing closed any entries whose
    /// requester device or authorization was revoked.
    pub fn reconcile_outbox(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let ids = self.outbox.pending_ids(None);
        for id in ids {
            let entry = self
                .outbox
                .get(id)
                .ok_or(IntentError::UnknownOutboxOperation)?
                .clone();
            if entry.intent.is_satisfied(&self.kernel, entry.requester) {
                let event = OutboxEvent::Complete { id };
                self.outbox.apply(&event, &self.kernel)?;
                self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
                continue;
            }
            let device_ok = self
                .kernel
                .identity(entry.requester.user)
                .and_then(|identity| identity.current_device(entry.requester.device))
                .is_ok();
            let scope_ok = match &entry.intent {
                OutboxIntent::UserChanges { changes, .. } => {
                    !changes.next_manager.as_ref().is_some_and(|mgr| {
                        self.kernel
                            .identity(entry.requester.user)
                            .and_then(|id| {
                                id.manager()
                                    .map(|m| Some(mgr.term) != m.term.checked_add(1))
                            })
                            .unwrap_or(true)
                    })
                }
                OutboxIntent::DomainMember {
                    domain, user, role, ..
                } => self.kernel.authority(*domain).is_ok_and(|auth| {
                    let Ok(caller_role) = auth.member_role(entry.requester.user) else {
                        return false;
                    };
                    let Ok(old_role) = auth.member_role(*user) else {
                        return false;
                    };
                    caller_role.is_some_and(|cr| {
                        old_role.is_none_or(|r| cr.can_manage(r))
                            && role.is_none_or(|r| cr.can_manage(r))
                    }) && old_role != Some(Role::Owner)
                        && *role != Some(Role::Owner)
                }),
                OutboxIntent::DomainSeal { domain } => self
                    .kernel
                    .authority(*domain)
                    .is_ok_and(|auth| auth.can_edit(entry.requester.user).is_ok()),
                OutboxIntent::DomainGrantAdmission {
                    domain,
                    grant,
                    user,
                    ..
                } => self.kernel.authority(*domain).is_ok_and(|auth| {
                    let Some(admit) = grant.admit_member() else {
                        return false;
                    };
                    let uses_ok = admit
                        .audience
                        .max_uses()
                        .is_none_or(|m| auth.grant_use_count(grant.grant_id).unwrap_or(0) < m);
                    let issuer_dev_ok = self
                        .kernel
                        .identity(grant.issuer.subject.user)
                        .and_then(|id| id.current_device(grant.issuer.subject.device))
                        .is_ok();
                    let Ok(caller_role) = auth.member_role(entry.requester.user) else {
                        return false;
                    };
                    let Ok(issuer_role) = auth.member_role(grant.issuer.subject.user) else {
                        return false;
                    };
                    let Ok(target_role) = auth.member_role(*user) else {
                        return false;
                    };
                    caller_role.is_some_and(|cr| matches!(cr, Role::Owner | Role::Manager { .. }))
                        && issuer_role.is_some_and(|ir| ir.can_manage(admit.role))
                        && target_role.is_none()
                        && issuer_dev_ok
                        && !auth.is_grant_revoked(grant.grant_id).unwrap_or(true)
                        && uses_ok
                }),
                OutboxIntent::DomainRevokeGrant { domain, grant_id } => {
                    self.kernel.authority(*domain).is_ok_and(|auth| {
                        let caller_ok = auth.member_role(entry.requester.user).is_ok_and(|role| {
                            role.is_some_and(|cr| matches!(cr, Role::Owner | Role::Manager { .. }))
                        });
                        caller_ok && !auth.is_grant_revoked(*grant_id).unwrap_or(true)
                    })
                }
            };
            if !device_ok || !scope_ok {
                self.mark_outbox_failed_closed(id, entropy)?;
            }
        }
        Ok(())
    }

    pub fn pending_outbox_operations(
        &self,
        caller: &Caller,
        scope: Option<ControlScope>,
    ) -> Result<Vec<OperationId>, IntentError> {
        self.kernel()?.caller_subject(caller)?;
        Ok(self.outbox.pending_ids(scope))
    }

    pub(crate) fn mark_outbox_failed_closed(
        &mut self,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxStatus, IntentError> {
        let Some(entry) = self.outbox.get(id) else {
            return Err(IntentError::UnknownOutboxOperation);
        };
        if entry.phase == OutboxPhase::FailedClosed {
            return Ok(entry.status());
        }
        if entry.phase == OutboxPhase::Completed {
            return Err(IntentError::OutboxOperationConflict);
        }
        let event = OutboxEvent::FailClosed { id };
        self.outbox.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
        self.outbox
            .status(id)
            .ok_or(IntentError::InvalidOutboxOperation)
    }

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
            return match existing.phase {
                OutboxPhase::FailedClosed => Err(IntentError::OutboxRejected),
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
            self.outbox.status(id).expect("enqueued outbox entry"),
        ))
    }

    #[expect(clippy::too_many_arguments)]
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
            return match existing.phase {
                OutboxPhase::FailedClosed => Err(IntentError::OutboxRejected),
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
            self.outbox.status(id).expect("enqueued outbox entry"),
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
            return match existing.phase {
                OutboxPhase::FailedClosed => Err(IntentError::OutboxRejected),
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
            self.outbox.status(id).expect("enqueued outbox entry"),
        ))
    }

    pub(crate) fn build_optional_phase_access_grant(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        user: UserId,
        include_history: bool,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<Box<PhaseAccessGrant>>, IntentError> {
        if !include_history {
            return Ok(None);
        }
        let kernel = self.kernel()?;
        let authority = kernel.authority(domain)?;
        if authority.status() != ControlStatus::Ready {
            return Ok(None);
        }
        let Ok(phase_handle) = kernel.open_phase_secret_handle(caller, domain) else {
            return Ok(None);
        };
        let Ok(binding) = kernel.phase_secret_binding(&phase_handle).cloned() else {
            return Ok(None);
        };
        let index_binding = authority.domain_index_binding();
        let Some(phase_secret) = StoredPhaseSecret::load(&self.store, &binding)? else {
            return Ok(None);
        };
        let Some(index_key) = StoredDomainIndexKey::load(&self.store, index_binding)? else {
            return Ok(None);
        };
        match kernel.prepare_phase_access_grant(
            caller,
            domain,
            user,
            nonce,
            &phase_secret.secret,
            &index_key.key,
            entropy,
        ) {
            Ok(pg) => Ok(Some(Box::new(pg))),
            Err(RuleError::NotAuthorized | RuleError::WaitingKeys | RuleError::StaleGeneration) => {
                Ok(None)
            }
            Err(err) => Err(err.into()),
        }
    }

    #[expect(clippy::too_many_arguments)]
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
            return match existing.phase {
                OutboxPhase::FailedClosed => Err(IntentError::OutboxRejected),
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
            self.outbox.status(id).expect("enqueued outbox entry"),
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
            return match existing.phase {
                OutboxPhase::FailedClosed => Err(IntentError::OutboxRejected),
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
            self.outbox.status(id).expect("enqueued outbox entry"),
        ))
    }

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
        match entry.phase {
            OutboxPhase::Completed => return Ok(None),
            OutboxPhase::FailedClosed => return Err(IntentError::OutboxRejected),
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
            (OutboxIntent::DomainRevokeGrant { .. }, OutboxRequest::Domain(request)) => {
                Ok(Some(ManagementSubmitRequest::Domain {
                    request,
                    user_controls: Vec::new(),
                    grant_prior_history: false,
                }))
            }
            _ => Err(IntentError::InvalidOutboxOperation),
        }
    }

    #[expect(clippy::too_many_arguments)]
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
        let caller_subject = self.kernel()?.caller_subject(caller)?;
        let scope = match &request {
            ManagementSubmitRequest::User(req) => req.body.scope,
            ManagementSubmitRequest::Domain { request, .. } => request.body.scope,
        };
        let peer = self
            .kernel()?
            .check_replica_management_scope(session, connection, scope)?;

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
                    DomainChange::Seal | DomainChange::RevokeGrant { .. } => {}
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

    fn sign_user_changes_request(
        &self,
        subject: Subject,
        predecessor: UserControlId,
        term: u64,
        requester: protocol_types::DeviceRef,
        nonce: IntentNonce,
        action: DeviceChanges,
    ) -> Result<SignedRequest<DeviceChanges>, IntentError> {
        let signer = self.local_device_key(subject)?;
        Ok(SignedRequest::sign(
            Request {
                scope: ControlScope::User(subject.user),
                predecessor,
                term,
                requester,
                nonce,
                action,
            },
            &signer,
        )?)
    }

    #[expect(clippy::too_many_arguments)]
    fn sign_domain_proposal_request(
        &self,
        subject: Subject,
        domain: AccessDomainId,
        predecessor: DomainControlId,
        term: u64,
        requester: protocol_types::DeviceRef,
        nonce: IntentNonce,
        action: DomainProposal,
    ) -> Result<SignedRequest<DomainProposal>, IntentError> {
        let signer = self.local_device_key(subject)?;
        Ok(SignedRequest::sign(
            Request {
                scope: ControlScope::Domain(domain),
                predecessor,
                term,
                requester,
                nonce,
                action,
            },
            &signer,
        )?)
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
