use std::collections::{BTreeMap, BTreeSet};

use protocol_crypto::{CeremonySecret, EntropySource};
use protocol_types::local::RecordRevision;
use protocol_types::{
    AccessDomainId, DomainControlId, EndpointId, IdentityProfileId, IntentNonce, InvitationId,
    OperationId, ProtocolProfileId, SpaceId, UserId,
};
use replica_kernel::authority::Role;
use replica_kernel::replication::{
    AuthenticatedConnection, DomainInvitationV1, InvitationChallenge, InvitationClaimRequest,
    InvitationClaimResponse, InvitationHello, prove_invitation_claim, verify_invitation_claim,
};
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, ControlStatus, RuleError, Subject};
use zeroize::Zeroizing;

use super::ResourceSession;
use crate::IntentError;
use crate::control_evidence::ControlEvidenceKey;
use crate::invitation::{
    ClaimerInvitationPhase, ClaimerInvitationStatus, InvitationEvent, InviterInvitationPhase,
    InviterInvitationStatus, StoredClaimerInvitation, StoredInviterInvitation,
};
use crate::journal::{SessionEntry, SessionEvent};
use crate::outbox::{OutboxExecution, OutboxPhase};

impl<R: Repository> ResourceSession<R> {
    pub(super) fn confirm_replayed_invitation(
        &self,
        entry: &SessionEntry,
    ) -> Result<(), IntentError> {
        let SessionEvent::Invitation(event) = &entry.event else {
            return Ok(());
        };
        let key = match event {
            InvitationEvent::CreateInviter { invitation, .. } => {
                StoredInviterInvitation::key(&self.store, *invitation)?
            }
            InvitationEvent::ImportClaimer { invitation, .. } => {
                StoredClaimerInvitation::key(&self.store, *invitation)?
            }
            _ => return Ok(()),
        };
        let (revision, fingerprint) = entry
            .effects
            .get(&key)
            .ok_or(IntentError::InvalidSessionState)?;
        if *revision != RecordRevision::FIRST {
            return Err(IntentError::InvalidSessionState);
        }
        self.store.verify_effect(key, *revision, *fingerprint)
    }

    #[expect(clippy::too_many_arguments)]
    pub fn create_domain_invitation(
        &mut self,
        caller: &Caller,
        protocol_profile: ProtocolProfileId,
        domain: AccessDomainId,
        space: Option<SpaceId>,
        role: Role,
        include_history: bool,
        expected_user: Option<UserId>,
        endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<DomainInvitationV1, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        if role == Role::Owner {
            return Err(RuleError::InvalidChange.into());
        }
        if space.is_some() && !include_history {
            return Err(RuleError::InvalidChange.into());
        }
        if space.is_some_and(|s| s.default_domain() != domain) {
            return Err(RuleError::WrongScope.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let (identity_head, device_ref, domain_genesis) = {
            let kernel = self.kernel()?;
            let identity = kernel.identity(subject.user)?;
            if identity.status() == ControlStatus::Fork {
                return Err(RuleError::ControlFork.into());
            }
            let device = identity.current_device(subject.device)?;
            if device.registration().endpoint != endpoint {
                return Err(RuleError::WrongScope.into());
            }
            let authority = kernel.authority(domain)?;
            if authority.status() != ControlStatus::Ready {
                return Err(RuleError::ControlFork.into());
            }
            let inviter_role = authority
                .member_roles()?
                .get(&subject.user)
                .copied()
                .ok_or(RuleError::NotAuthorized)?;
            if !inviter_role.can_manage(role) {
                return Err(RuleError::NotAuthorized.into());
            }
            if !include_history
                && (authority.has_non_empty_seals()
                    || !kernel
                        .current_seal_index(caller, domain)?
                        .claims()
                        .is_empty())
            {
                return Err(RuleError::InvalidChange.into());
            }
            (
                identity.current_control()?,
                device.reference(),
                authority.domain_index_binding().genesis,
            )
        };
        let inviter_controls = self
            .local_control_evidence_closure([ControlEvidenceKey::User(
                subject.user,
                identity_head,
            )])?
            .ok_or(IntentError::InvalidSessionState)?;
        let signer = self.local_device_key(subject)?;
        let secret = CeremonySecret::generate(entropy)?;
        let stored = StoredInviterInvitation {
            invitation: secret.invitation_id(),
            secret_bytes: Zeroizing::new(*secret.expose_secret()),
            protocol_profile,
            domain,
            domain_genesis,
            space,
            role,
            include_history,
            expected_user,
        };
        let invitation = DomainInvitationV1::sign(
            secret,
            protocol_profile,
            device_ref,
            endpoint,
            inviter_controls,
            domain,
            domain_genesis,
            space,
            role,
            include_history,
            expected_user,
            &signer,
        )?;
        let write = stored.save_write(&self.store, entropy)?;
        let event = InvitationEvent::CreateInviter {
            invitation: invitation.invitation,
            inviter: subject,
            protocol_profile,
            domain,
            domain_genesis,
            space,
            role,
            include_history,
            expected_user,
        };
        self.invitations.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Invitation(event), vec![write], entropy)?;
        Ok(invitation)
    }

    pub fn inviter_invitation_status(
        &self,
        caller: &Caller,
        invitation: InvitationId,
    ) -> Result<InviterInvitationStatus, IntentError> {
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .invitations
            .get_inviter(invitation)
            .ok_or(IntentError::UnknownInvitation)?;
        if state.inviter != subject {
            return Err(RuleError::WrongSubject.into());
        }
        Ok(state.status())
    }

    pub fn revoke_domain_invitation(
        &mut self,
        caller: &Caller,
        invitation: InvitationId,
        entropy: &mut impl EntropySource,
    ) -> Result<InviterInvitationStatus, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .invitations
            .get_inviter(invitation)
            .ok_or(IntentError::UnknownInvitation)?;
        if state.inviter != subject {
            return Err(RuleError::WrongSubject.into());
        }
        if state.phase == InviterInvitationPhase::Revoked {
            return Ok(state.status());
        }
        if state.phase == InviterInvitationPhase::Consumed {
            return Err(IntentError::InvitationConsumed);
        }
        let event = InvitationEvent::RevokeInviter { invitation };
        self.invitations.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Invitation(event), Vec::new(), entropy)?;
        Ok(self
            .invitations
            .get_inviter(invitation)
            .expect("revoked invitation")
            .status())
    }

    pub fn begin_invitation_challenge(
        &mut self,
        caller: &Caller,
        invitation: InvitationId,
        hello: &InvitationHello,
        entropy: &mut impl EntropySource,
    ) -> Result<InvitationChallenge, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .invitations
            .get_inviter(invitation)
            .ok_or(IntentError::UnknownInvitation)?
            .clone();
        if state.inviter != subject {
            return Err(RuleError::WrongSubject.into());
        }
        if hello.invitation != invitation {
            return Err(RuleError::WrongScope.into());
        }
        let inviter_endpoint = self
            .kernel()?
            .identity(subject.user)?
            .current_device(subject.device)?
            .registration()
            .endpoint;
        let mut inviter_challenge = [0u8; 32];
        entropy
            .fill_256_bits(&mut inviter_challenge)
            .map_err(|_| protocol_crypto::CryptoError::EntropyUnavailable)?;
        match state.phase {
            InviterInvitationPhase::Active => {
                if let Some(ch) = &state.challenge
                    && ch.claimer_endpoint == hello.claimer_endpoint
                    && ch.claimer_challenge == hello.claimer_challenge
                {
                    return Ok(InvitationChallenge {
                        invitation,
                        inviter_endpoint,
                        inviter_challenge: ch.inviter_challenge,
                    });
                }
                let event = InvitationEvent::ChallengeInviter {
                    invitation,
                    claimer_endpoint: hello.claimer_endpoint,
                    claimer_challenge: hello.claimer_challenge,
                    inviter_challenge,
                };
                self.invitations.apply(&event, &self.kernel)?;
                self.persist_event(SessionEvent::Invitation(event), Vec::new(), entropy)?;
            }
            InviterInvitationPhase::Consumed | InviterInvitationPhase::Revoked => {
                self.invitations
                    .set_ephemeral_challenge(invitation, inviter_challenge);
            }
        }
        Ok(InvitationChallenge {
            invitation,
            inviter_endpoint,
            inviter_challenge,
        })
    }

    #[expect(clippy::too_many_arguments)]
    pub fn claim_domain_invitation(
        &mut self,
        caller: &Caller,
        connection: &AuthenticatedConnection,
        invitation: InvitationId,
        expected_identity_profile: IdentityProfileId,
        request: &InvitationClaimRequest,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<InvitationClaimResponse, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .invitations
            .get_inviter(invitation)
            .ok_or(IntentError::UnknownInvitation)?
            .clone();
        if state.inviter != subject {
            return Err(RuleError::WrongSubject.into());
        }
        let ephemeral = self.invitations.take_ephemeral_challenge(invitation);
        if state.phase == InviterInvitationPhase::Revoked {
            return Ok(InvitationClaimResponse::Rejected);
        }
        if state.phase == InviterInvitationPhase::Consumed {
            let Some(existing_claimer) = state.claimer else {
                return Ok(InvitationClaimResponse::Rejected);
            };
            if request.transcript.claimer.subject != existing_claimer {
                return Ok(InvitationClaimResponse::Rejected);
            }
        }

        let expected_challenge = match state.phase {
            InviterInvitationPhase::Active => state
                .challenge
                .map(|c| c.inviter_challenge)
                .ok_or(IntentError::InvalidInvitation)?,
            InviterInvitationPhase::Consumed => ephemeral.ok_or(IntentError::InvalidInvitation)?,
            InviterInvitationPhase::Revoked => unreachable!(),
        };
        let stored = StoredInviterInvitation::load(&self.store, invitation)?
            .ok_or(IntentError::UnknownInvitation)?;
        let Ok((_claimer_identity, claimer_ref)) = verify_invitation_claim(
            connection,
            &stored.secret(),
            expected_challenge,
            stored.expected_user,
            expected_identity_profile,
            request,
        ) else {
            return Ok(InvitationClaimResponse::Rejected);
        };

        self.apply_verified_user_controls(
            claimer_ref.subject.user,
            expected_identity_profile,
            &request.claimer_controls,
            entropy,
        )?;

        if state.phase == InviterInvitationPhase::Consumed {
            let authority = self.kernel()?.authority(stored.domain)?;
            if authority
                .member_roles()?
                .get(&claimer_ref.subject.user)
                .is_some_and(|r| *r == stored.role)
            {
                return Ok(InvitationClaimResponse::Admitted {
                    domain: stored.domain,
                    domain_genesis: stored.domain_genesis,
                    head: authority.current_control()?,
                });
            }
            if let Some(op) = state.operation
                && self
                    .outbox
                    .get(op)
                    .is_some_and(|entry| entry.phase == OutboxPhase::FailedClosed)
            {
                return Ok(InvitationClaimResponse::Rejected);
            }
            let host = authority.manager()?.host;
            return Ok(InvitationClaimResponse::PendingManagementHost {
                domain: stored.domain,
                domain_genesis: stored.domain_genesis,
                host,
            });
        }

        let operation = OperationId::for_invitation_admission(invitation);
        let outcome = match self.execute_or_enqueue_domain_member(
            caller,
            operation,
            stored.domain,
            stored.protocol_profile,
            claimer_ref.subject.user,
            Some(stored.role),
            stored.include_history,
            nonce,
            entropy,
        ) {
            Ok(outcome) => outcome,
            Err(
                IntentError::Rule(
                    RuleError::NotAuthorized | RuleError::InvalidChange | RuleError::DeviceRetired,
                )
                | IntentError::OutboxRejected,
            ) => return Ok(InvitationClaimResponse::Rejected),
            Err(error) => return Err(error),
        };
        let consume_event = InvitationEvent::ConsumeInviter {
            invitation,
            claimer: claimer_ref.subject,
            operation,
        };
        self.invitations.apply(&consume_event, &self.kernel)?;
        self.persist_event(SessionEvent::Invitation(consume_event), Vec::new(), entropy)?;

        let authority = self.kernel()?.authority(stored.domain)?;
        match outcome {
            OutboxExecution::Executed(_) => Ok(InvitationClaimResponse::Admitted {
                domain: stored.domain,
                domain_genesis: stored.domain_genesis,
                head: authority.current_control()?,
            }),
            OutboxExecution::Queued(_) => Ok(InvitationClaimResponse::PendingManagementHost {
                domain: stored.domain,
                domain_genesis: stored.domain_genesis,
                host: authority.manager()?.host,
            }),
        }
    }

    pub fn import_domain_invitation(
        &mut self,
        caller: &Caller,
        invitation: &DomainInvitationV1,
        expected_identity_profile: IdentityProfileId,
        entropy: &mut impl EntropySource,
    ) -> Result<ClaimerInvitationStatus, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        if let Some(existing) = self.invitations.get_claimer(invitation.invitation) {
            return if existing.claimer == subject
                && existing.inviter == invitation.inviter.subject
                && existing.domain == invitation.domain
                && existing.domain_genesis == invitation.domain_genesis
                && existing.space == invitation.space
                && existing.role == invitation.role
                && existing.include_history == invitation.include_history
            {
                Ok(existing.status())
            } else {
                Err(IntentError::InvitationConflict)
            };
        }
        if invitation
            .expected_user
            .is_some_and(|expected| expected != subject.user)
        {
            return Err(RuleError::WrongSubject.into());
        }
        let inviter_id = invitation.verify(expected_identity_profile)?;
        self.apply_verified_user_controls(
            inviter_id.user(),
            expected_identity_profile,
            &invitation.inviter_controls,
            entropy,
        )?;
        let copy = DomainInvitationV1 {
            invitation: invitation.invitation,
            secret: CeremonySecret::from_bytes(*invitation.secret.expose_secret()),
            protocol_profile: invitation.protocol_profile,
            inviter: invitation.inviter,
            inviter_endpoint: invitation.inviter_endpoint,
            inviter_controls: invitation.inviter_controls.clone(),
            domain: invitation.domain,
            domain_genesis: invitation.domain_genesis,
            space: invitation.space,
            role: invitation.role,
            include_history: invitation.include_history,
            expected_user: invitation.expected_user,
            signature: invitation.signature,
        };
        let stored = StoredClaimerInvitation { invitation: copy };
        let write = stored.save_write(&self.store, entropy)?;
        let event = InvitationEvent::ImportClaimer {
            invitation: invitation.invitation,
            claimer: subject,
            inviter: invitation.inviter.subject,
            domain: invitation.domain,
            domain_genesis: invitation.domain_genesis,
            space: invitation.space,
            role: invitation.role,
            include_history: invitation.include_history,
        };
        self.invitations.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Invitation(event), vec![write], entropy)?;
        Ok(self
            .invitations
            .get_claimer(invitation.invitation)
            .expect("imported claimer invitation")
            .status())
    }

    pub fn claimer_invitation_status(
        &self,
        caller: &Caller,
        invitation: InvitationId,
    ) -> Result<ClaimerInvitationStatus, IntentError> {
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .invitations
            .get_claimer(invitation)
            .ok_or(IntentError::UnknownInvitation)?;
        if state.claimer != subject {
            return Err(RuleError::WrongSubject.into());
        }
        Ok(state.status())
    }

    pub fn claimer_invitation_hello(
        &self,
        caller: &Caller,
        invitation: InvitationId,
        entropy: &mut impl EntropySource,
    ) -> Result<InvitationHello, IntentError> {
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .invitations
            .get_claimer(invitation)
            .ok_or(IntentError::UnknownInvitation)?;
        if state.claimer != subject {
            return Err(RuleError::WrongSubject.into());
        }
        let claimer_endpoint = self
            .kernel()?
            .identity(subject.user)?
            .current_device(subject.device)?
            .registration()
            .endpoint;
        let mut claimer_challenge = [0u8; 32];
        entropy
            .fill_256_bits(&mut claimer_challenge)
            .map_err(|_| protocol_crypto::CryptoError::EntropyUnavailable)?;
        Ok(InvitationHello {
            invitation,
            claimer_endpoint,
            claimer_challenge,
        })
    }

    pub fn prove_claimer_invitation(
        &self,
        caller: &Caller,
        connection: &AuthenticatedConnection,
        hello: &InvitationHello,
        challenge: &InvitationChallenge,
    ) -> Result<InvitationClaimRequest, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        let state = self
            .invitations
            .get_claimer(hello.invitation)
            .ok_or(IntentError::UnknownInvitation)?;
        if state.claimer != subject {
            return Err(RuleError::WrongSubject.into());
        }
        let stored = StoredClaimerInvitation::load(&self.store, hello.invitation)?
            .ok_or(IntentError::UnknownInvitation)?;
        let identity = kernel.identity(subject.user)?;
        let claimer_ref = identity.current_device(subject.device)?.reference();
        let claimer_controls = self
            .local_control_evidence_closure([ControlEvidenceKey::User(
                subject.user,
                identity.current_control()?,
            )])?
            .ok_or(IntentError::InvalidSessionState)?;
        let signer = self.local_device_key(subject)?;
        Ok(prove_invitation_claim(
            connection,
            &stored.invitation,
            hello,
            challenge,
            claimer_ref,
            claimer_controls,
            &signer,
        )?)
    }

    pub fn apply_claimer_invitation_response(
        &mut self,
        caller: &Caller,
        invitation: InvitationId,
        response: &InvitationClaimResponse,
        entropy: &mut impl EntropySource,
    ) -> Result<ClaimerInvitationStatus, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .invitations
            .get_claimer(invitation)
            .ok_or(IntentError::UnknownInvitation)?
            .clone();
        if state.claimer != subject {
            return Err(RuleError::WrongSubject.into());
        }
        let (phase, host) = match response {
            InvitationClaimResponse::Admitted {
                domain,
                domain_genesis,
                ..
            } => {
                if *domain != state.domain || *domain_genesis != state.domain_genesis {
                    return Err(IntentError::InvalidInvitation);
                }
                (ClaimerInvitationPhase::Admitted, None)
            }
            InvitationClaimResponse::PendingManagementHost {
                domain,
                domain_genesis,
                host,
            } => {
                if *domain != state.domain || *domain_genesis != state.domain_genesis {
                    return Err(IntentError::InvalidInvitation);
                }
                (ClaimerInvitationPhase::PendingManagementHost, Some(*host))
            }
            InvitationClaimResponse::Rejected => (ClaimerInvitationPhase::Rejected, None),
        };
        let event = InvitationEvent::RecordClaimerOutcome {
            invitation,
            phase,
            host,
        };
        self.invitations.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Invitation(event), Vec::new(), entropy)?;
        Ok(self
            .invitations
            .get_claimer(invitation)
            .expect("updated claimer invitation")
            .status())
    }

    pub fn known_domain_anchors(
        &self,
        caller: &Caller,
    ) -> Result<Vec<(AccessDomainId, DomainControlId)>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        let mut anchors = BTreeMap::new();
        for domain in kernel.domain_ids() {
            let authority = kernel.authority(domain)?;
            if authority.can_read(subject.user).is_ok() {
                anchors.insert(domain, authority.domain_index_binding().genesis);
            }
        }
        for entry in self.invitations.claimer_entries() {
            if entry.claimer.user == subject.user && entry.phase != ClaimerInvitationPhase::Rejected
            {
                anchors.entry(entry.domain).or_insert(entry.domain_genesis);
            }
        }
        Ok(anchors.into_iter().collect())
    }

    pub fn known_invitation_peers(
        &self,
        caller: &Caller,
    ) -> Result<Vec<(Subject, EndpointId)>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        let mut peers = BTreeSet::new();
        for entry in self.invitations.claimer_entries() {
            if entry.claimer.user != subject.user || entry.phase == ClaimerInvitationPhase::Rejected
            {
                continue;
            }
            if let Some(stored) = StoredClaimerInvitation::load(&self.store, entry.invitation)? {
                peers.insert((entry.inviter, stored.invitation.inviter_endpoint));
            }
            if let Some(host) = entry.host
                && let Ok(identity) = kernel.identity(host.user)
                && let Ok(device) = identity.current_device(host.device)
            {
                peers.insert((host, device.registration().endpoint));
            }
        }
        Ok(peers.into_iter().collect())
    }
}
