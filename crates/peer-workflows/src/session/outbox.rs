use protocol_crypto::EntropySource;
use protocol_types::blind_mailbox::{
    MAX_MANAGEMENT_DECISION_REASON_BYTES, ManagementDecisionOutcomeV1, ManagementDecisionPayloadV1,
};
use protocol_types::control::ControlScope;
use protocol_types::{AccessDomainId, DomainControlId, IntentNonce, OperationId, UserControlId};
use replica_kernel::authority::{DomainProposal, Role};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, Request, RuleError, SignedRequest, Subject};

use super::ResourceSession;
use crate::IntentError;
use crate::journal::SessionEvent;
use crate::outbox::{OutboxEvent, OutboxIntent, OutboxPhase, OutboxStatus};

mod execution;
mod refresh;
mod submission;

pub(crate) use refresh::{
    RefreshMode, refresh_domain_for_member, refresh_user_domains_on_local_host,
};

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
                OutboxIntent::DomainSetGroupMember {
                    domain,
                    user,
                    active,
                    ..
                } => self.kernel.authority(*domain).is_ok_and(|auth| {
                    let caller_ok = auth
                        .member_role(entry.requester.user)
                        .is_ok_and(|role| role.is_some_and(|cr| cr.is_manager_or_owner()));
                    let member_ok =
                        !*active || auth.member_role(*user).is_ok_and(|role| role.is_some());
                    caller_ok && member_ok
                }),
                OutboxIntent::DomainRevokeWriteGrant { domain, grant } => {
                    self.kernel.authority(*domain).is_ok_and(|auth| {
                        let caller_ok = auth
                            .member_role(entry.requester.user)
                            .is_ok_and(|role| role.is_some_and(|cr| cr.is_manager_or_owner()));
                        caller_ok && !auth.is_write_grant_revoked(*grant).unwrap_or(true)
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
        if matches!(
            entry.phase,
            OutboxPhase::Completed | OutboxPhase::Rejected(_)
        ) {
            return Err(IntentError::OutboxOperationConflict);
        }
        let event = OutboxEvent::FailClosed { id };
        self.outbox.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
        self.outbox
            .status(id)
            .ok_or(IntentError::InvalidOutboxOperation)
    }

    /// Applies an authenticated management host decision received via `SYS_TOPIC_MANAGEMENT_DECISION`.
    ///
    /// Returns `Ok(None)` if `decision.operation_id` is not tracked in this store's local outbox.
    pub fn apply_management_decision(
        &mut self,
        caller: &Caller,
        sender: Subject,
        decision: &ManagementDecisionPayloadV1,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<OutboxStatus>, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let Some(entry) = self.outbox.get(decision.operation_id).cloned() else {
            return Ok(None);
        };
        if entry.requester != subject {
            return Err(RuleError::WrongSubject.into());
        }
        if entry.intent.scope_for(entry.requester) != ControlScope::Domain(decision.target_domain) {
            return Err(RuleError::WrongScope.into());
        }
        let authority = self.kernel()?.authority(decision.target_domain)?;
        if authority.manager()?.host != sender {
            return Err(RuleError::NotAuthorized.into());
        }
        if entry.phase.is_terminal() {
            return Ok(Some(entry.status()));
        }
        match &decision.outcome {
            ManagementDecisionOutcomeV1::Rejected { reason } => {
                if reason.is_empty() || reason.len() > MAX_MANAGEMENT_DECISION_REASON_BYTES {
                    return Err(IntentError::InvalidManagementResult);
                }
                let event = OutboxEvent::Reject {
                    id: decision.operation_id,
                    reason: reason.clone(),
                };
                self.outbox.apply(&event, &self.kernel)?;
                self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
            }
            ManagementDecisionOutcomeV1::StaleDomain | ManagementDecisionOutcomeV1::NotHost => {
                if entry.phase != OutboxPhase::NeedsResync {
                    let event = OutboxEvent::MarkNeedsResync {
                        id: decision.operation_id,
                    };
                    self.outbox.apply(&event, &self.kernel)?;
                    self.persist_event(SessionEvent::ManagementOutbox(event), Vec::new(), entropy)?;
                }
            }
        }
        Ok(self.outbox.status(decision.operation_id))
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

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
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
