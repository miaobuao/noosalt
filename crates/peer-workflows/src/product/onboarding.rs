use protocol_crypto::{EntropySource, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::{
    AccessDomainId, CanonicalSet, DeviceId, DomainControlId, EndpointId, IdentityProfileId,
    IntentNonce, InvitationId, OperationId, PairingCeremonyId, ProtocolProfileId, SpaceId,
    UserControlId, UserId,
};
use replica_kernel::authority::{DomainProposal, Role};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::replication::{
    DomainInvitationV1, InvitationClaimResponse, PairingOfferV1, PairingPollResponse,
};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{Appointment, ControlRecord, GrantAudience, RuleError, Subject};

use super::{Host, ProductError};
use crate::{
    ApproverPairingStatus, ClaimerInvitationRecord, ClaimerInvitationStatus, DomainGrantSummary,
    EnrolleePairingOutcome, EnrolleePairingPhase, EnrolleePairingStatus, InviterInvitationStatus,
    KeyHostInteraction, OutboxExecution, OutboxStatus, StoreKeyHost,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceSummary {
    pub device: DeviceId,
    pub endpoint: EndpointId,
    pub is_local: bool,
    pub is_management_host: bool,
    pub is_retired: bool,
}

impl<R: InstallationRepository, O: ObjectRepository> Host<R, O> {
    pub fn create_pairing_offer(
        &mut self,
        protocol_profile: ProtocolProfileId,
        endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<PairingOfferV1, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.create_pairing_offer(caller, protocol_profile, endpoint, entropy)?)
        })
    }

    pub fn approve_pairing_ceremony(
        &mut self,
        ceremony: PairingCeremonyId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<ApproverPairingStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.approve_pairing_ceremony(caller, ceremony, nonce, entropy)?)
        })
    }

    pub fn reject_pairing_ceremony(
        &mut self,
        ceremony: PairingCeremonyId,
        entropy: &mut impl EntropySource,
    ) -> Result<ApproverPairingStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.reject_pairing_ceremony(caller, ceremony, entropy)?)
        })
    }

    pub fn dismiss_pairing_ceremony(
        &mut self,
        ceremony: PairingCeremonyId,
        entropy: &mut impl EntropySource,
    ) -> Result<(), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.dismiss_pairing_ceremony(caller, ceremony, entropy)?)
        })
    }

    pub fn approver_pairing_status(
        &mut self,
        ceremony: PairingCeremonyId,
    ) -> Result<ApproverPairingStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.approver_pairing_status(caller, ceremony)?)
        })
    }

    pub fn approver_pairings(&mut self) -> Result<Vec<ApproverPairingStatus>, ProductError> {
        self.with_session_and_objects(|session, _, caller| Ok(session.approver_pairings(caller)?))
    }

    /// Initialize zero-mnemonic enrollment on an uninitialized blank host.
    pub fn begin_enrollee_pairing(
        &mut self,
        offer: &PairingOfferV1,
        local_endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<EnrolleePairingStatus, ProductError> {
        if self.caller.is_some() {
            return Err(ProductError::AlreadyInitialized);
        }
        Ok(self
            .host
            .session_mut()?
            .begin_enrollee_pairing(offer, local_endpoint, entropy)?)
    }

    pub fn enrollee_pairing_status(&self) -> Result<Option<EnrolleePairingStatus>, ProductError> {
        Ok(self.host.session()?.enrollee_pairing_status()?)
    }

    pub fn reset_enrollee_pairing(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<PairingCeremonyId>, ProductError> {
        if self.caller.is_some() {
            return Err(ProductError::AlreadyInitialized);
        }
        Ok(self.host.session_mut()?.reset_enrollee_pairing(entropy)?)
    }

    pub fn enrollee_pairing_approver_endpoint(
        &self,
    ) -> Result<Option<(EndpointId, EnrolleePairingPhase)>, ProductError> {
        Ok(self.host.session()?.enrollee_pairing_approver_endpoint()?)
    }

    pub fn unlock_enrollee_pairing(
        &mut self,
        key_host: &mut impl StoreKeyHost,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<EnrolleePairingStatus, ProductError> {
        self.caller = None;
        self.files.clear_plans();
        let attempt = self.host.begin_enrollee_pairing_unlock()?;
        let key = match key_host.unseal(attempt.store_id(), interaction) {
            Ok(key) => key,
            Err(error) => {
                self.host.cancel_enrollee_pairing_unlock(&attempt)?;
                return Err(error.into());
            }
        };
        let status = self
            .host
            .complete_protected_enrollee_pairing_unlock(attempt, key, entropy)?;
        if status.phase == EnrolleePairingPhase::Enrolled {
            self.caller = Some(self.host.adopt_local_device(status.local_subject)?);
        }
        Ok(status)
    }

    pub fn complete_enrollee_pairing_poll(
        &mut self,
        response: PairingPollResponse,
        entropy: &mut impl EntropySource,
    ) -> Result<EnrolleePairingOutcome, ProductError> {
        let outcome = self
            .host
            .session_mut()?
            .apply_enrollee_pairing_poll(response, entropy)?;
        if let EnrolleePairingOutcome::Enrolled(subject) = outcome {
            self.caller = Some(self.host.adopt_local_device(subject)?);
        }
        Ok(outcome)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_space_invitation(
        &mut self,
        protocol_profile: ProtocolProfileId,
        space: SpaceId,
        role: Role,
        include_history: bool,
        audience: GrantAudience,
        expires_at_unix_secs: Option<u64>,
        endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainInvitationV1, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            if space == SpaceId::personal(caller.subject().user) {
                return Err(RuleError::NotAuthorized.into());
            }
            Ok(session.create_domain_invitation(
                caller,
                protocol_profile,
                space.default_domain(),
                Some(space),
                role,
                include_history,
                audience,
                expires_at_unix_secs,
                endpoint,
                entropy,
            )?)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_domain_invitation(
        &mut self,
        protocol_profile: ProtocolProfileId,
        domain: AccessDomainId,
        role: Role,
        include_history: bool,
        audience: GrantAudience,
        expires_at_unix_secs: Option<u64>,
        endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainInvitationV1, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            if domain == SpaceId::personal(caller.subject().user).default_domain() {
                return Err(RuleError::NotAuthorized.into());
            }
            Ok(session.create_domain_invitation(
                caller,
                protocol_profile,
                domain,
                None,
                role,
                include_history,
                audience,
                expires_at_unix_secs,
                endpoint,
                entropy,
            )?)
        })
    }

    pub fn revoke_domain_grant(
        &mut self,
        domain: AccessDomainId,
        grant_id: InvitationId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.revoke_domain_grant(caller, domain, grant_id, nonce, entropy)?)
        })
    }

    pub fn list_domain_grants(
        &mut self,
        domain: AccessDomainId,
        now_unix_secs: u64,
    ) -> Result<Vec<DomainGrantSummary>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.list_domain_grants(caller, domain, now_unix_secs)?)
        })
    }

    pub fn inviter_invitation_status(
        &mut self,
        invitation: InvitationId,
    ) -> Result<InviterInvitationStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.inviter_invitation_status(caller, invitation)?)
        })
    }

    pub fn import_invitation(
        &mut self,
        invitation: &DomainInvitationV1,
        entrypoints: Vec<(EndpointId, Vec<String>)>,
        hint_space_name: Option<String>,
        expected_identity_profile: IdentityProfileId,
        entropy: &mut impl EntropySource,
    ) -> Result<ClaimerInvitationStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.import_domain_invitation(
                caller,
                invitation,
                entrypoints,
                hint_space_name,
                expected_identity_profile,
                entropy,
            )?)
        })
    }

    pub fn list_claimer_invitations(
        &mut self,
    ) -> Result<Vec<ClaimerInvitationRecord>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.list_claimer_invitations(caller)?)
        })
    }

    pub fn dismiss_claimer_invitation(
        &mut self,
        invitation: InvitationId,
        entropy: &mut impl EntropySource,
    ) -> Result<(), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.dismiss_claimer_invitation(caller, invitation, entropy)?)
        })
    }

    pub fn claimer_invitation_status(
        &mut self,
        invitation: InvitationId,
    ) -> Result<ClaimerInvitationStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.claimer_invitation_status(caller, invitation)?)
        })
    }

    pub fn apply_claimer_invitation_response(
        &mut self,
        invitation: InvitationId,
        expected_identity_profile: IdentityProfileId,
        responder_endpoint: EndpointId,
        response: &InvitationClaimResponse,
        entropy: &mut impl EntropySource,
    ) -> Result<ClaimerInvitationStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.apply_claimer_invitation_response(
                caller,
                invitation,
                expected_identity_profile,
                responder_endpoint,
                response,
                entropy,
            )?)
        })
    }

    pub fn retire_device(
        &mut self,
        operation: OperationId,
        protocol_profile: ProtocolProfileId,
        device: DeviceId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<UserControlId>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let outcome = session.execute_or_enqueue_user_changes(
                caller,
                operation,
                protocol_profile,
                DeviceChanges {
                    enroll: Vec::new(),
                    retire: CanonicalSet::new(vec![device]),
                    next_manager: None,
                },
                nonce,
                entropy,
            )?;
            Ok(match outcome {
                OutboxExecution::Executed(record) => {
                    OutboxExecution::Executed(UserControlId::from_object_id(record.object_id()))
                }
                OutboxExecution::Queued(status) => OutboxExecution::Queued(status),
            })
        })
    }

    pub fn list_user_devices(&mut self) -> Result<Vec<DeviceSummary>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let subject = kernel.caller_subject(caller)?;
            let identity = kernel.identity(subject.user)?;
            let manager_host = identity.manager().ok().map(|m| m.host);
            let devices = identity.all_devices()?;
            Ok(devices
                .into_iter()
                .map(|(reg, is_retired)| DeviceSummary {
                    device: reg.subject.device,
                    endpoint: reg.endpoint,
                    is_local: reg.subject == subject,
                    is_management_host: !is_retired && manager_host == Some(reg.subject),
                    is_retired,
                })
                .collect())
        })
    }

    pub fn request_management_handover(
        &mut self,
        operation: OperationId,
        protocol_profile: ProtocolProfileId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<UserControlId>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let (subject, next_term) = {
                let kernel = session.kernel()?;
                let subject = kernel.caller_subject(caller)?;
                let identity = kernel.identity(subject.user)?;
                let manager = identity.manager()?;
                if manager.host == subject {
                    return Err(ProductError::InvalidInput);
                }
                let next_term = manager.term.checked_add(1).ok_or(RuleError::WrongTerm)?;
                (subject, next_term)
            };
            let management =
                ManagementSigningKey::generate(ControlScope::User(subject.user), entropy)?;
            session.cache_local_private_key(caller, &management, entropy)?;
            let appointment = Appointment::new(next_term, subject, &management)?;
            let outcome = session.execute_or_enqueue_user_changes(
                caller,
                operation,
                protocol_profile,
                DeviceChanges {
                    enroll: Vec::new(),
                    retire: CanonicalSet::new(Vec::new()),
                    next_manager: Some(appointment),
                },
                nonce,
                entropy,
            )?;
            Ok(match outcome {
                OutboxExecution::Executed(record) => {
                    OutboxExecution::Executed(UserControlId::from_object_id(record.object_id()))
                }
                OutboxExecution::Queued(status) => OutboxExecution::Queued(status),
            })
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn propose_domain_member(
        &mut self,
        operation: OperationId,
        domain: AccessDomainId,
        protocol_profile: ProtocolProfileId,
        user: UserId,
        role: Option<Role>,
        grant_prior_history: bool,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<DomainControlId>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let caller_user = caller.subject().user;
            if domain == SpaceId::personal(caller_user).default_domain() && user != caller_user {
                return Err(RuleError::NotAuthorized.into());
            }
            let outcome = session.execute_or_enqueue_domain_member(
                caller,
                operation,
                domain,
                protocol_profile,
                user,
                role,
                grant_prior_history,
                nonce,
                entropy,
            )?;
            Ok(match outcome {
                OutboxExecution::Executed(record) => {
                    OutboxExecution::Executed(DomainControlId::from_object_id(record.object_id()))
                }
                OutboxExecution::Queued(status) => OutboxExecution::Queued(status),
            })
        })
    }

    pub fn pending_outbox_operations(
        &mut self,
        scope: Option<ControlScope>,
    ) -> Result<Vec<OperationId>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.pending_outbox_operations(caller, scope)?)
        })
    }

    pub fn outbox_status(&mut self, operation: OperationId) -> Result<OutboxStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.outbox_status(caller, operation)?)
        })
    }

    pub fn apply_management_decision(
        &mut self,
        sender: Subject,
        decision: &protocol_types::blind_mailbox::ManagementDecisionPayloadV1,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<OutboxStatus>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.apply_management_decision(caller, sender, decision, entropy)?)
        })
    }

    pub fn known_domain_anchors(
        &mut self,
    ) -> Result<Vec<(AccessDomainId, DomainControlId)>, ProductError> {
        self.with_session_and_objects(
            |session, _, caller| Ok(session.known_domain_anchors(caller)?),
        )
    }

    pub fn known_invitation_peers(&mut self) -> Result<Vec<(Subject, EndpointId)>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.known_invitation_peers(caller)?)
        })
    }

    pub fn known_peer_endpoints(&mut self) -> Result<Vec<(Subject, EndpointId)>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.kernel()?.known_peer_endpoints(caller)?)
        })
    }
}
