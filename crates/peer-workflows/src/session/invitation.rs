use std::collections::{BTreeMap, BTreeSet};

use protocol_crypto::{CeremonySecret, EntropySource};
use protocol_types::local::RecordRevision;
use protocol_types::{
    AccessDomainId, DomainControlId, EndpointId, IdentityProfileId, IntentNonce, InvitationId,
    OperationId, ProtocolProfileId, SpaceId,
};
use replica_kernel::authority::{DomainProposal, Role};
use replica_kernel::replication::{
    AuthenticatedConnection, DomainInvitationV1, InvitationChallenge, InvitationClaimRequest,
    InvitationClaimResponse, InvitationHello, prove_invitation_claim, verify_invitation_claim,
};
use replica_kernel::repository::Repository;
use replica_kernel::{
    Caller, ControlRecord, ControlStatus, GrantAction, GrantAudience, RuleError, SignedGrantV1,
    Subject, replay_user_identity,
};

use super::ResourceSession;
use crate::IntentError;
use crate::control_evidence::ControlEvidenceKey;
use crate::invitation::{
    ClaimerInvitationPhase, ClaimerInvitationRecord, ClaimerInvitationStatus, DomainGrantSummary,
    InvitationEvent, InviterInvitationPhase, InviterInvitationStatus, StoredClaimerInvitation,
    StoredInviterInvitation,
};
use crate::journal::{SessionEntry, SessionEvent};
use crate::outbox::OutboxExecution;

impl<R: Repository> ResourceSession<R> {
    pub(super) fn confirm_replayed_invitation(
        &self,
        entry: &SessionEntry,
    ) -> Result<(), IntentError> {
        let SessionEvent::Invitation(event) = &entry.event else {
            return Ok(());
        };
        let key = match event {
            InvitationEvent::CreateInviter { grant, .. } => {
                StoredInviterInvitation::key(&self.store, grant.grant_id)?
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

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_domain_invitation(
        &mut self,
        caller: &Caller,
        protocol_profile: ProtocolProfileId,
        domain: AccessDomainId,
        space: Option<SpaceId>,
        role: Role,
        include_history: bool,
        audience: GrantAudience,
        expires_at_unix_secs: Option<u64>,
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
        if let GrantAudience::Open { max_uses: Some(0) } = audience {
            return Err(RuleError::InvalidChange.into());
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
                .member_role(subject.user)?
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
        let issuer_controls = self
            .local_control_evidence_closure([ControlEvidenceKey::User(
                subject.user,
                identity_head,
            )])?
            .ok_or(IntentError::InvalidSessionState)?;
        let signer = self.local_device_key(subject)?;
        let secret = CeremonySecret::generate(entropy)?;
        let action = GrantAction::AdmitMember {
            domain,
            domain_genesis,
            space,
            role,
            include_history,
            audience,
        };
        let invitation = DomainInvitationV1::sign(
            secret,
            protocol_profile,
            device_ref,
            endpoint,
            issuer_controls,
            expires_at_unix_secs,
            action,
            &signer,
        )?;
        let stored = StoredInviterInvitation {
            grant: invitation.grant.clone(),
            space,
        };
        let write = stored.save_write(&self.store, entropy)?;
        let event = InvitationEvent::CreateInviter {
            grant: Box::new(invitation.grant.clone()),
            space,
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
        if state.grant.issuer.subject != subject {
            return Err(RuleError::WrongSubject.into());
        }
        Ok(state.status())
    }

    /// Revoke an issued grant locally AND on-chain (so delegated Owners/Managers
    /// reject any future claim attempts).
    pub fn revoke_domain_grant(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        grant_id: InvitationId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let op = OperationId::for_grant_revocation(domain, grant_id);
        let outcome = self
            .execute_or_enqueue_domain_revoke_grant(caller, op, domain, grant_id, nonce, entropy)?;
        if let Some(state) = self.invitations.get_inviter(grant_id)
            && state.phase != InviterInvitationPhase::Revoked
        {
            let event = InvitationEvent::RevokeInviter {
                invitation: grant_id,
            };
            self.invitations.apply(&event, &self.kernel)?;
            self.persist_event(SessionEvent::Invitation(event), Vec::new(), entropy)?;
        }
        Ok(outcome)
    }

    pub fn list_domain_grants(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        now_unix_secs: u64,
    ) -> Result<Vec<DomainGrantSummary>, IntentError> {
        let subject = self.kernel()?.caller_subject(caller)?;
        let kernel = self.kernel()?;
        let authority = kernel.authority(domain)?;
        let role = authority
            .member_role(subject.user)?
            .ok_or(RuleError::NotAuthorized)?;
        if !matches!(role, Role::Owner | Role::Manager { .. }) {
            return Err(RuleError::NotAuthorized.into());
        }
        let revoked_set = authority.revoked_grants()?;
        let uses_map = authority.grant_uses()?;

        let mut grants_by_id: BTreeMap<InvitationId, (SignedGrantV1, Option<SpaceId>)> =
            BTreeMap::new();
        for grant in authority.known_grants() {
            if let Some(admit) = grant.admit_member()
                && admit.domain == domain
            {
                let space = admit.space;
                grants_by_id.insert(grant.grant_id, (grant, space));
            }
        }
        for entry in self.invitations.inviter_entries() {
            if let Some(admit) = entry.grant.admit_member()
                && admit.domain == domain
            {
                grants_by_id
                    .entry(entry.grant.grant_id)
                    .or_insert_with(|| (entry.grant.clone(), entry.space));
            }
        }

        let mut summaries = Vec::with_capacity(grants_by_id.len());
        for (grant_id, (grant, space)) in grants_by_id {
            let Some(admit) = grant.admit_member() else {
                continue;
            };
            let uses = uses_map.get(&grant_id).copied().unwrap_or(0);
            let local_revoked = self
                .invitations
                .get_inviter(grant_id)
                .is_some_and(|s| s.phase == InviterInvitationPhase::Revoked);
            let revoked = revoked_set.contains(&grant_id) || local_revoked;
            let expired = grant
                .expires_at_unix_secs
                .is_some_and(|exp| now_unix_secs > exp);
            let exhausted = admit.audience.max_uses().is_some_and(|max| uses >= max);
            summaries.push(DomainGrantSummary {
                grant_id,
                domain: admit.domain,
                space: space.or(admit.space),
                issuer: grant.issuer.subject,
                role: admit.role,
                include_history: admit.include_history,
                audience: *admit.audience,
                expires_at_unix_secs: grant.expires_at_unix_secs,
                uses,
                revoked,
                expired,
                exhausted,
            });
        }
        Ok(summaries)
    }

    pub fn begin_invitation_challenge(
        &mut self,
        caller: &Caller,
        hello: &InvitationHello,
        expected_identity_profile: IdentityProfileId,
        entropy: &mut impl EntropySource,
    ) -> Result<InvitationChallenge, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        hello.grant.verify_signature()?;
        let Some(admit) = hello.grant.admit_member() else {
            return Err(RuleError::InvalidChange.into());
        };
        let domain = admit.domain;
        let domain_genesis = admit.domain_genesis;
        let grant_id = hello.grant.grant_id;
        let issuer = hello.grant.issuer;

        let subject = self.kernel()?.caller_subject(caller)?;
        let responder_endpoint = {
            let kernel = self.kernel()?;
            let authority = kernel.authority(domain)?;
            if authority.domain_index_binding().genesis != domain_genesis {
                return Err(RuleError::WrongScope.into());
            }
            let caller_role = authority
                .member_role(subject.user)?
                .ok_or(RuleError::NotAuthorized)?;
            if !matches!(caller_role, Role::Owner | Role::Manager { .. }) {
                return Err(RuleError::NotAuthorized.into());
            }
            kernel
                .identity(subject.user)?
                .current_device(subject.device)?
                .registration()
                .endpoint
        };

        if !hello.issuer_controls.is_empty()
            && self
                .kernel()?
                .identity(issuer.subject.user)
                .and_then(|id| id.historical_device(issuer))
                .is_err()
            && replay_user_identity(
                &hello.issuer_controls,
                issuer.subject.user,
                expected_identity_profile,
            )
            .is_ok()
        {
            self.apply_verified_user_controls(
                issuer.subject.user,
                expected_identity_profile,
                &hello.issuer_controls,
                entropy,
            )?;
        }

        let mut responder_challenge = [0u8; 32];
        entropy
            .fill_256_bits(&mut responder_challenge)
            .map_err(|_| protocol_crypto::CryptoError::EntropyUnavailable)?;
        self.invitations.insert_ephemeral_challenge(
            (grant_id, hello.claimer_endpoint, hello.claimer_challenge),
            hello.grant.clone(),
            responder_challenge,
        );
        Ok(InvitationChallenge {
            invitation: grant_id,
            responder_endpoint,
            responder_challenge,
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn claim_domain_invitation(
        &mut self,
        caller: &Caller,
        connection: &AuthenticatedConnection,
        expected_identity_profile: IdentityProfileId,
        request: &InvitationClaimRequest,
        nonce: IntentNonce,
        now_unix_secs: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<(InvitationId, InvitationClaimResponse), IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let challenge_key = (
            request.transcript.invitation,
            request.transcript.claimer_endpoint,
            request.transcript.claimer_challenge,
        );
        let (grant, expected_challenge) = self
            .invitations
            .take_ephemeral_challenge(&challenge_key)
            .ok_or(IntentError::InvalidInvitation)?;
        let grant_id = grant.grant_id;
        let Ok((_claimer_identity, claimer_ref)) = verify_invitation_claim(
            connection,
            &grant,
            expected_challenge,
            expected_identity_profile,
            request,
        ) else {
            return Ok((grant_id, InvitationClaimResponse::Rejected));
        };

        self.apply_verified_user_controls(
            claimer_ref.subject.user,
            expected_identity_profile,
            &request.claimer_controls,
            entropy,
        )?;

        let Some(admit) = grant.admit_member() else {
            return Ok((grant_id, InvitationClaimResponse::Rejected));
        };
        let domain = admit.domain;
        let domain_genesis = admit.domain_genesis;
        let target_role = admit.role;
        let audience_max = admit.audience.max_uses();
        let profile = grant.protocol_profile;
        let claimer_user = claimer_ref.subject.user;

        let (responder, responder_controls) = {
            let kernel = self.kernel()?;
            let identity = kernel.identity(subject.user)?;
            let device_ref = identity.current_device(subject.device)?.reference();
            let controls = self
                .local_control_evidence_closure([ControlEvidenceKey::User(
                    subject.user,
                    identity.current_control()?,
                )])?
                .ok_or(IntentError::InvalidSessionState)?;
            (device_ref, controls)
        };

        // Check if claimer is already admitted idempotently.
        {
            let kernel = self.kernel()?;
            let authority = kernel.authority(domain)?;
            if let Some(existing_role) = authority.member_role(claimer_user)? {
                if existing_role == target_role {
                    return Ok((
                        grant_id,
                        InvitationClaimResponse::Admitted {
                            domain,
                            domain_genesis,
                            head: authority.current_control()?,
                            responder,
                            responder_controls,
                        },
                    ));
                }
                return Ok((grant_id, InvitationClaimResponse::Rejected));
            }
            if grant
                .expires_at_unix_secs
                .is_some_and(|exp| now_unix_secs > exp)
                || authority.is_grant_revoked(grant_id)?
            {
                return Ok((grant_id, InvitationClaimResponse::Rejected));
            }
            let current_uses = authority.grant_use_count(grant_id)?;
            if audience_max.is_some_and(|max| current_uses >= max) {
                return Ok((grant_id, InvitationClaimResponse::Rejected));
            }
        }

        let operation = OperationId::for_grant_admission(grant_id, claimer_user);
        let outcome = match self.execute_or_enqueue_domain_grant_admission(
            caller,
            operation,
            profile,
            grant,
            claimer_user,
            nonce,
            now_unix_secs,
            entropy,
        ) {
            Ok(outcome) => outcome,
            Err(
                IntentError::Rule(
                    RuleError::NotAuthorized
                    | RuleError::InvalidChange
                    | RuleError::DeviceRetired
                    | RuleError::WrongScope
                    | RuleError::WrongSubject,
                )
                | IntentError::OutboxRejected,
            ) => return Ok((grant_id, InvitationClaimResponse::Rejected)),
            Err(error) => return Err(error),
        };
        if self.invitations.get_inviter(grant_id).is_some() {
            let consume_event = InvitationEvent::ConsumeInviter {
                invitation: grant_id,
                claimer: claimer_ref.subject,
                operation,
            };
            self.invitations.apply(&consume_event, &self.kernel)?;
            self.persist_event(SessionEvent::Invitation(consume_event), Vec::new(), entropy)?;
        }

        let authority = self.kernel()?.authority(domain)?;
        let resp = match outcome {
            OutboxExecution::Executed(_) => InvitationClaimResponse::Admitted {
                domain,
                domain_genesis,
                head: authority.current_control()?,
                responder,
                responder_controls,
            },
            OutboxExecution::Queued(_) => InvitationClaimResponse::PendingManagementHost {
                domain,
                domain_genesis,
                host: authority.manager()?.host,
                responder,
                responder_controls,
            },
        };
        Ok((grant_id, resp))
    }

    pub fn import_domain_invitation(
        &mut self,
        caller: &Caller,
        invitation: &DomainInvitationV1,
        entrypoints: Vec<(EndpointId, Vec<String>)>,
        hint_space_name: Option<String>,
        expected_identity_profile: IdentityProfileId,
        entropy: &mut impl EntropySource,
    ) -> Result<ClaimerInvitationStatus, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let Some(admit) = invitation.grant.admit_member() else {
            return Err(RuleError::InvalidChange.into());
        };
        let grant_id = invitation.invitation_id();
        if let Some(existing) = self.invitations.get_claimer(grant_id).cloned() {
            if existing.claimer == subject
                && existing.inviter == invitation.grant.issuer.subject
                && existing.domain == admit.domain
                && existing.domain_genesis == admit.domain_genesis
                && existing.space == admit.space
                && existing.role == admit.role
                && existing.include_history == admit.include_history
            {
                if existing.dismissed {
                    let event = InvitationEvent::RecordClaimerOutcome {
                        invitation: grant_id,
                        phase: existing.phase,
                        host: existing.host,
                        responder: existing.responder,
                        responder_endpoint: existing.responder_endpoint,
                    };
                    self.invitations.apply(&event, &self.kernel)?;
                    self.persist_event(SessionEvent::Invitation(event), Vec::new(), entropy)?;
                    return Ok(self
                        .invitations
                        .get_claimer(grant_id)
                        .ok_or(IntentError::InvalidSessionState)?
                        .status());
                }
                return Ok(existing.status());
            }
            return Err(IntentError::InvitationConflict);
        }
        if let GrantAudience::Targeted(expected) = admit.audience
            && *expected != subject.user
        {
            return Err(RuleError::WrongSubject.into());
        }
        let issuer_id = invitation.verify(expected_identity_profile)?;
        self.apply_verified_user_controls(
            issuer_id.user(),
            expected_identity_profile,
            &invitation.issuer_controls,
            entropy,
        )?;
        let copy = DomainInvitationV1 {
            grant: invitation.grant.clone(),
            secret: CeremonySecret::from_bytes(*invitation.secret.expose_secret()),
            issuer_endpoint: invitation.issuer_endpoint,
            issuer_controls: invitation.issuer_controls.clone(),
        };
        let stored = StoredClaimerInvitation {
            invitation: copy,
            entrypoints,
            hint_space_name: hint_space_name.clone(),
        };
        let write = stored.save_write(&self.store, entropy)?;
        let event = InvitationEvent::ImportClaimer {
            invitation: grant_id,
            claimer: subject,
            inviter: invitation.grant.issuer.subject,
            domain: admit.domain,
            domain_genesis: admit.domain_genesis,
            space: admit.space,
            role: admit.role,
            include_history: admit.include_history,
            hint_space_name,
            expires_at_unix_secs: invitation.grant.expires_at_unix_secs,
        };
        self.invitations.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Invitation(event), vec![write], entropy)?;
        Ok(self
            .invitations
            .get_claimer(grant_id)
            .ok_or(IntentError::InvalidSessionState)?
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

    pub fn list_claimer_invitations(
        &self,
        caller: &Caller,
    ) -> Result<Vec<ClaimerInvitationRecord>, IntentError> {
        let subject = self.kernel()?.caller_subject(caller)?;
        let mut out = Vec::new();
        for entry in self.invitations.claimer_entries() {
            if entry.claimer != subject || entry.dismissed {
                continue;
            }
            let entrypoints = StoredClaimerInvitation::load(&self.store, entry.invitation)?
                .map(|stored| stored.entrypoints)
                .unwrap_or_default();
            out.push(ClaimerInvitationRecord {
                status: entry.status(),
                entrypoints,
            });
        }
        Ok(out)
    }

    pub fn dismiss_claimer_invitation(
        &mut self,
        caller: &Caller,
        invitation: InvitationId,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .invitations
            .get_claimer(invitation)
            .ok_or(IntentError::UnknownInvitation)?;
        if state.claimer != subject {
            return Err(RuleError::WrongSubject.into());
        }
        if state.dismissed {
            return Ok(());
        }
        let event = InvitationEvent::DismissClaimer { invitation };
        self.invitations.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Invitation(event), Vec::new(), entropy)?;
        Ok(())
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
        let stored = StoredClaimerInvitation::load(&self.store, invitation)?
            .ok_or(IntentError::UnknownInvitation)?;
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
            grant: stored.invitation.grant,
            issuer_controls: stored.invitation.issuer_controls,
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
        let grant_id = hello.grant.grant_id;
        let state = self
            .invitations
            .get_claimer(grant_id)
            .ok_or(IntentError::UnknownInvitation)?;
        if state.claimer != subject {
            return Err(RuleError::WrongSubject.into());
        }
        let stored = StoredClaimerInvitation::load(&self.store, grant_id)?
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
        expected_identity_profile: IdentityProfileId,
        responder_endpoint: EndpointId,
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
        let (phase, host, responder, verified_ep) = match response {
            InvitationClaimResponse::Admitted {
                domain,
                domain_genesis,
                responder,
                responder_controls,
                ..
            } => {
                if *domain != state.domain || *domain_genesis != state.domain_genesis {
                    return Err(IntentError::InvalidInvitation);
                }
                let id = replay_user_identity(
                    responder_controls,
                    responder.subject.user,
                    expected_identity_profile,
                )?;
                if id.status() == ControlStatus::Fork {
                    return Err(RuleError::ControlFork.into());
                }
                id.historical_device(*responder)?;
                let dev = id.current_device(responder.subject.device)?;
                if dev.registration().endpoint != responder_endpoint {
                    return Err(RuleError::WrongScope.into());
                }
                self.apply_verified_user_controls(
                    responder.subject.user,
                    expected_identity_profile,
                    responder_controls,
                    entropy,
                )?;
                (
                    ClaimerInvitationPhase::Admitted,
                    None,
                    Some(responder.subject),
                    Some(responder_endpoint),
                )
            }
            InvitationClaimResponse::PendingManagementHost {
                domain,
                domain_genesis,
                host,
                responder,
                responder_controls,
            } => {
                if *domain != state.domain || *domain_genesis != state.domain_genesis {
                    return Err(IntentError::InvalidInvitation);
                }
                let id = replay_user_identity(
                    responder_controls,
                    responder.subject.user,
                    expected_identity_profile,
                )?;
                if id.status() == ControlStatus::Fork {
                    return Err(RuleError::ControlFork.into());
                }
                id.historical_device(*responder)?;
                let dev = id.current_device(responder.subject.device)?;
                if dev.registration().endpoint != responder_endpoint {
                    return Err(RuleError::WrongScope.into());
                }
                self.apply_verified_user_controls(
                    responder.subject.user,
                    expected_identity_profile,
                    responder_controls,
                    entropy,
                )?;
                (
                    ClaimerInvitationPhase::PendingManagementHost,
                    Some(*host),
                    Some(responder.subject),
                    Some(responder_endpoint),
                )
            }
            InvitationClaimResponse::Rejected => {
                (ClaimerInvitationPhase::Rejected, None, None, None)
            }
        };
        let event = InvitationEvent::RecordClaimerOutcome {
            invitation,
            phase,
            host,
            responder,
            responder_endpoint: verified_ep,
        };
        self.invitations.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Invitation(event), Vec::new(), entropy)?;
        Ok(self
            .invitations
            .get_claimer(invitation)
            .ok_or(IntentError::InvalidSessionState)?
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
            if entry.claimer.user == subject.user
                && !entry.dismissed
                && entry.phase != ClaimerInvitationPhase::Rejected
            {
                anchors.entry(entry.domain).or_insert(entry.domain_genesis);
            }
        }
        for link in crate::conversation::load_conversation_links_for_user(self, subject.user)? {
            anchors
                .entry(link.conversation_domain)
                .or_insert(link.conversation_genesis);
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
            if entry.claimer.user != subject.user
                || entry.dismissed
                || entry.phase == ClaimerInvitationPhase::Rejected
            {
                continue;
            }
            if let Some(stored) = StoredClaimerInvitation::load(&self.store, entry.invitation)? {
                peers.insert((entry.inviter, stored.invitation.issuer_endpoint));
            }
            if let (Some(responder), Some(responder_ep)) =
                (entry.responder, entry.responder_endpoint)
            {
                peers.insert((responder, responder_ep));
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
