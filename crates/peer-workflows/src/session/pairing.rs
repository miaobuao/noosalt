use protocol_crypto::{
    CeremonySecret, DeviceSigningKey, EntropySource, HpkeReceivingKey, ProtectablePrivateKey,
};
use protocol_types::local::{LocalPrivateKeyId, RecordRevision};
use protocol_types::{
    CanonicalSet, EndpointId, IntentNonce, OperationId, PairingCeremonyId, ProtocolProfileId,
};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::identity::DeviceRegistration;
use replica_kernel::replication::{
    AuthenticatedConnection, PairingApproverChallenge, PairingApproverProof, PairingEnrolleeHello,
    PairingEnrolleeProof, PairingOfferV1, PairingPollResponse, PairingTranscript,
    prove_pairing_enrollee, verify_pairing_approver_proof,
};
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, ControlStatus, RuleError, Subject, replay_user_identity};
use zeroize::Zeroizing;

use super::ResourceSession;
use crate::control_evidence::ControlEvidenceKey;
use crate::journal::{SessionEntry, SessionEvent};
use crate::outbox::OutboxPhase;
use crate::pairing::{
    ApproverPairingPhase, ApproverPairingState, ApproverPairingStatus, EnrolleePairingOutcome,
    EnrolleePairingPhase, EnrolleePairingStatus, PairingEvent, StoredApproverOffer,
    StoredEnrolleeOffer,
};
use crate::{IntentError, PrivateKeyBinding};

impl<R: Repository> ResourceSession<R> {
    pub(super) fn confirm_replayed_pairing_ceremony(
        &self,
        entry: &SessionEntry,
    ) -> Result<(), IntentError> {
        let SessionEvent::Pairing(event) = &entry.event else {
            return Ok(());
        };
        let keys = match event {
            PairingEvent::CreateApprover { ceremony, .. } => {
                vec![StoredApproverOffer::key(&self.store, *ceremony)?]
            }
            PairingEvent::BeginEnrollee {
                ceremony,
                registration,
                ..
            } => {
                let subject = registration.subject;
                vec![
                    StoredEnrolleeOffer::key(&self.store, *ceremony)?,
                    PrivateKeyBinding {
                        subject,
                        key: LocalPrivateKeyId::DeviceSigning(subject.device),
                    }
                    .record_key(&self.store)?,
                    PrivateKeyBinding {
                        subject,
                        key: LocalPrivateKeyId::Receiving(registration.receiving_public_key),
                    }
                    .record_key(&self.store)?,
                ]
            }
            _ => return Ok(()),
        };
        for key in keys {
            let (revision, fingerprint) = entry
                .effects
                .get(&key)
                .ok_or(IntentError::InvalidSessionState)?;
            if *revision != RecordRevision::FIRST {
                return Err(IntentError::InvalidSessionState);
            }
            self.store.verify_effect(key, *revision, *fingerprint)?;
        }
        Ok(())
    }

    pub fn create_pairing_offer(
        &mut self,
        caller: &Caller,
        protocol_profile: ProtocolProfileId,
        endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<PairingOfferV1, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let (kernel, store) = self.parts()?;
        let subject = kernel.caller_subject(caller)?;
        let identity = kernel.identity(subject.user)?;
        if identity.status() == ControlStatus::Fork {
            return Err(RuleError::ControlFork.into());
        }
        let device = identity.current_device(subject.device)?;
        if device.registration().endpoint != endpoint {
            return Err(RuleError::WrongScope.into());
        }
        let signer = self.local_device_key(subject)?;
        let secret = CeremonySecret::generate(entropy)?;
        let stored = StoredApproverOffer {
            ceremony: secret.pairing_ceremony_id(),
            secret_bytes: Zeroizing::new(*secret.expose_secret()),
            protocol_profile,
            identity_profile: identity.profile(),
            user: subject.user,
            approver: device.reference(),
            approver_endpoint: endpoint,
        };
        let offer = PairingOfferV1::sign(
            secret,
            protocol_profile,
            identity.profile(),
            subject.user,
            device.reference(),
            endpoint,
            &signer,
        )?;
        let write = stored.save_write(store, entropy)?;
        let event = PairingEvent::CreateApprover {
            ceremony: offer.ceremony,
            approver: subject,
            protocol_profile,
            identity_profile: identity.profile(),
            approver_endpoint: endpoint,
        };
        self.pairing.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Pairing(event), vec![write], entropy)?;
        Ok(offer)
    }

    pub fn approver_pairing_status(
        &self,
        caller: &Caller,
        ceremony: PairingCeremonyId,
    ) -> Result<ApproverPairingStatus, IntentError> {
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .pairing
            .get_approver(ceremony)
            .ok_or(IntentError::UnknownPairingCeremony)?;
        if state.approver != subject {
            return Err(RuleError::WrongSubject.into());
        }
        Ok(state.status())
    }

    pub fn pairing_ceremony_status(
        &self,
        ceremony: PairingCeremonyId,
    ) -> Result<Option<ApproverPairingStatus>, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        Ok(self.pairing.get_approver(ceremony).map(|s| s.status()))
    }

    pub fn approver_pairings(
        &self,
        caller: &Caller,
    ) -> Result<Vec<ApproverPairingStatus>, IntentError> {
        let subject = self.kernel()?.caller_subject(caller)?;
        Ok(self
            .pairing
            .approver_entries()
            .filter(|state| state.approver == subject && !state.dismissed)
            .map(ApproverPairingState::status)
            .collect())
    }

    pub fn begin_approver_pairing_challenge(
        &mut self,
        caller: &Caller,
        ceremony: PairingCeremonyId,
        hello: &PairingEnrolleeHello,
        entropy: &mut impl EntropySource,
    ) -> Result<PairingApproverChallenge, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .pairing
            .get_approver(ceremony)
            .ok_or(IntentError::UnknownPairingCeremony)?
            .clone();
        if state.approver != subject {
            return Err(RuleError::WrongSubject.into());
        }
        if state.phase == ApproverPairingPhase::Rejected {
            return Err(IntentError::PairingRejected);
        }
        if hello.ceremony != ceremony
            || hello.protocol_profile != state.protocol_profile
            || hello.identity_profile != state.identity_profile
            || hello.user != state.approver.user
            || hello.approver.subject != state.approver
            || hello.registration.subject.user != state.approver.user
        {
            return Err(RuleError::WrongScope.into());
        }
        if self
            .kernel()?
            .identity(subject.user)?
            .current_device(subject.device)
            .is_err()
        {
            return Err(RuleError::DeviceRetired.into());
        }
        if state.phase == ApproverPairingPhase::Challenged
            && state.registration.as_ref() == Some(&hello.registration)
            && state.enrollee_challenge == Some(hello.enrollee_challenge)
            && let Some(challenge) = state.approver_challenge
        {
            return Ok(PairingApproverChallenge {
                ceremony,
                approver_endpoint: state.approver_endpoint,
                approver_challenge: challenge,
            });
        }
        let mut approver_challenge = [0u8; 32];
        entropy
            .fill_256_bits(&mut approver_challenge)
            .map_err(|_| protocol_crypto::CryptoError::EntropyUnavailable)?;
        let event = PairingEvent::ChallengeApprover {
            ceremony,
            registration: hello.registration.clone(),
            enrollee_challenge: hello.enrollee_challenge,
            approver_challenge,
        };
        self.pairing.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Pairing(event), Vec::new(), entropy)?;
        Ok(PairingApproverChallenge {
            ceremony,
            approver_endpoint: state.approver_endpoint,
            approver_challenge,
        })
    }

    pub fn verify_approver_pairing_enrollee(
        &mut self,
        caller: &Caller,
        connection: &AuthenticatedConnection,
        ceremony: PairingCeremonyId,
        proof: &PairingEnrolleeProof,
        entropy: &mut impl EntropySource,
    ) -> Result<PairingApproverProof, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .pairing
            .get_approver(ceremony)
            .ok_or(IntentError::UnknownPairingCeremony)?
            .clone();
        if state.approver != subject {
            return Err(RuleError::WrongSubject.into());
        }
        if state.phase == ApproverPairingPhase::Rejected {
            return Err(IntentError::PairingRejected);
        }
        let expected_challenge = state
            .approver_challenge
            .ok_or(IntentError::InvalidPairingCeremony)?;
        let stored = StoredApproverOffer::load(&self.store, ceremony)?
            .ok_or(IntentError::UnknownPairingCeremony)?;
        let signer = self.local_device_key(subject)?;
        let (registration, approver_proof) = self.kernel()?.verify_pairing_enrollee_proof(
            caller,
            connection,
            &stored.secret(),
            state.protocol_profile,
            expected_challenge,
            proof,
            &signer,
        )?;
        match state.phase {
            ApproverPairingPhase::Challenged => {
                let event = PairingEvent::VerifyApprover {
                    ceremony,
                    registration,
                };
                self.pairing.apply(&event, &self.kernel)?;
                self.persist_event(SessionEvent::Pairing(event), Vec::new(), entropy)?;
            }
            ApproverPairingPhase::Verified | ApproverPairingPhase::Approved => {
                if state.registration.as_ref() != Some(&registration) {
                    return Err(IntentError::PairingCeremonyConflict);
                }
            }
            ApproverPairingPhase::Offered | ApproverPairingPhase::Rejected => {
                return Err(IntentError::InvalidPairingCeremony);
            }
        }
        Ok(approver_proof)
    }

    pub fn approve_pairing_ceremony(
        &mut self,
        caller: &Caller,
        ceremony: PairingCeremonyId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<ApproverPairingStatus, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .pairing
            .get_approver(ceremony)
            .ok_or(IntentError::UnknownPairingCeremony)?
            .clone();
        if state.approver != subject {
            return Err(RuleError::WrongSubject.into());
        }
        let operation = OperationId::for_pairing_enrollment(ceremony);
        if state.phase == ApproverPairingPhase::Approved {
            return if state.operation == Some(operation) {
                Ok(state.status())
            } else {
                Err(IntentError::PairingCeremonyConflict)
            };
        }
        if state.phase != ApproverPairingPhase::Verified {
            return Err(IntentError::InvalidPairingCeremony);
        }
        let registration = state
            .registration
            .ok_or(IntentError::InvalidPairingCeremony)?;
        self.execute_or_enqueue_user_changes(
            caller,
            operation,
            state.protocol_profile,
            DeviceChanges {
                enroll: vec![registration],
                retire: CanonicalSet::new(Vec::new()),
                next_manager: None,
            },
            nonce,
            entropy,
        )?;
        let event = PairingEvent::ApproveApprover {
            ceremony,
            operation,
        };
        self.pairing.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Pairing(event), Vec::new(), entropy)?;
        Ok(self
            .pairing
            .get_approver(ceremony)
            .ok_or(IntentError::UnknownPairingCeremony)?
            .status())
    }

    pub fn reject_pairing_ceremony(
        &mut self,
        caller: &Caller,
        ceremony: PairingCeremonyId,
        entropy: &mut impl EntropySource,
    ) -> Result<ApproverPairingStatus, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .pairing
            .get_approver(ceremony)
            .ok_or(IntentError::UnknownPairingCeremony)?;
        if state.approver != subject {
            return Err(RuleError::WrongSubject.into());
        }
        if state.phase == ApproverPairingPhase::Rejected {
            return Ok(state.status());
        }
        if state.phase == ApproverPairingPhase::Approved {
            return Err(IntentError::PairingCeremonyConflict);
        }
        let event = PairingEvent::RejectApprover { ceremony };
        self.pairing.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Pairing(event), Vec::new(), entropy)?;
        Ok(self
            .pairing
            .get_approver(ceremony)
            .ok_or(IntentError::UnknownPairingCeremony)?
            .status())
    }

    pub fn dismiss_pairing_ceremony(
        &mut self,
        caller: &Caller,
        ceremony: PairingCeremonyId,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .pairing
            .get_approver(ceremony)
            .ok_or(IntentError::UnknownPairingCeremony)?;
        if state.approver != subject {
            return Err(RuleError::WrongSubject.into());
        }
        if state.dismissed {
            return Ok(());
        }
        let event = PairingEvent::DismissApprover { ceremony };
        self.pairing.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Pairing(event), Vec::new(), entropy)?;
        Ok(())
    }

    pub fn pairing_poll_response(
        &self,
        caller: &Caller,
        ceremony: PairingCeremonyId,
    ) -> Result<PairingPollResponse, IntentError> {
        let subject = self.kernel()?.caller_subject(caller)?;
        let state = self
            .pairing
            .get_approver(ceremony)
            .ok_or(IntentError::UnknownPairingCeremony)?;
        if state.approver != subject {
            return Err(RuleError::WrongSubject.into());
        }
        self.pairing_ceremony_poll_response(ceremony)
    }

    pub fn pairing_ceremony_poll_response(
        &self,
        ceremony: PairingCeremonyId,
    ) -> Result<PairingPollResponse, IntentError> {
        let kernel = self.kernel()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let state = self
            .pairing
            .get_approver(ceremony)
            .ok_or(IntentError::UnknownPairingCeremony)?;
        let subject = state.approver;
        if state.phase == ApproverPairingPhase::Rejected {
            return Ok(PairingPollResponse::Rejected);
        }
        let identity = kernel.identity(subject.user)?;
        if identity.current_device(subject.device).is_err()
            || identity.status() == ControlStatus::Fork
        {
            return Ok(PairingPollResponse::Rejected);
        }
        if let Some(registration) = &state.registration {
            match identity.current_device(registration.subject.device) {
                Ok(_) => {
                    let head = identity.current_control()?;
                    let controls = self
                        .local_control_evidence_closure([ControlEvidenceKey::User(
                            subject.user,
                            head,
                        )])?
                        .ok_or(IntentError::InvalidSessionState)?;
                    return Ok(PairingPollResponse::Enrolled { controls });
                }
                Err(RuleError::DeviceRetired) => {
                    return Ok(PairingPollResponse::Rejected);
                }
                Err(_) if identity.has_device(registration.subject.device) => {
                    return Ok(PairingPollResponse::Rejected);
                }
                Err(_) => {}
            }
        }
        if state.phase == ApproverPairingPhase::Approved {
            if let Some(op) = state.operation
                && self.outbox.get(op).is_some_and(|entry| {
                    matches!(
                        entry.phase,
                        OutboxPhase::FailedClosed | OutboxPhase::Rejected(_)
                    )
                })
            {
                return Ok(PairingPollResponse::Rejected);
            }
            let host = identity.manager()?.host;
            return Ok(PairingPollResponse::PendingManagementHost { host });
        }
        Ok(PairingPollResponse::PendingApproval)
    }

    /// Initialize an un-enrolled blank store for zero-mnemonic pairing. Keys
    /// are sealed durably before any network exchange without registering them in
    /// the kernel until enrollment evidence completes.
    pub fn begin_enrollee_pairing(
        &mut self,
        offer: &PairingOfferV1,
        local_endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<EnrolleePairingStatus, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        offer.verify_self_consistent()?;
        if let Some(existing) = self.pairing.enrollee() {
            if existing.ceremony == offer.ceremony
                && existing.offer_user == offer.user
                && existing.approver == offer.approver
                && existing.approver_endpoint == offer.approver_endpoint
                && existing.protocol_profile == offer.protocol_profile
                && existing.identity_profile == offer.identity_profile
                && existing.registration.endpoint == local_endpoint
            {
                return Ok(existing.status());
            }
            return Err(IntentError::PairingCeremonyConflict);
        }
        if self.frontier.count != 0 || self.user_setup.status.is_some() {
            return Err(IntentError::PairingCeremonyConflict);
        }

        let signing = DeviceSigningKey::generate(entropy)?;
        let receiving = HpkeReceivingKey::generate(entropy)?;
        let registration =
            DeviceRegistration::sign(offer.user, local_endpoint, receiving.public_key(), &signing)?;
        let mut enrollee_challenge = [0u8; 32];
        entropy
            .fill_256_bits(&mut enrollee_challenge)
            .map_err(|_| protocol_crypto::CryptoError::EntropyUnavailable)?;

        let offer_copy = PairingOfferV1 {
            ceremony: offer.ceremony,
            secret: CeremonySecret::from_bytes(*offer.secret.expose_secret()),
            protocol_profile: offer.protocol_profile,
            identity_profile: offer.identity_profile,
            user: offer.user,
            approver: offer.approver,
            approver_endpoint: offer.approver_endpoint,
            signature: offer.signature,
        };
        let stored = StoredEnrolleeOffer {
            offer: offer_copy,
            local_endpoint,
            registration: registration.clone(),
            enrollee_challenge,
        };
        let subject = registration.subject;
        let signing_binding = PrivateKeyBinding {
            subject,
            key: signing.local_key_id(),
        };
        let receiving_binding = PrivateKeyBinding {
            subject,
            key: receiving.local_key_id(),
        };
        let writes = vec![
            stored.save_write(&self.store, entropy)?,
            self.store.prepare_private_key(
                signing_binding.record_key(&self.store)?,
                &signing,
                entropy,
            )?,
            self.store.prepare_private_key(
                receiving_binding.record_key(&self.store)?,
                &receiving,
                entropy,
            )?,
        ];
        let event = PairingEvent::BeginEnrollee {
            ceremony: offer.ceremony,
            offer_user: offer.user,
            identity_profile: offer.identity_profile,
            protocol_profile: offer.protocol_profile,
            approver: offer.approver,
            approver_endpoint: offer.approver_endpoint,
            registration,
            enrollee_challenge,
        };
        self.pairing.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Pairing(event), writes, entropy)?;
        Ok(self
            .pairing
            .enrollee()
            .ok_or(IntentError::UnknownPairingCeremony)?
            .status())
    }

    pub fn enrollee_pairing_status(&self) -> Result<Option<EnrolleePairingStatus>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        Ok(self.pairing.enrollee().map(|s| s.status()))
    }

    pub fn reset_enrollee_pairing(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<PairingCeremonyId>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        let Some(state) = self.pairing.enrollee() else {
            return Ok(None);
        };
        if state.phase == EnrolleePairingPhase::Enrolled {
            return Err(IntentError::PairingCeremonyConflict);
        }
        let ceremony = state.ceremony;
        let event = PairingEvent::ResetEnrollee { ceremony };
        self.pairing.apply(&event, &self.kernel)?;
        self.persist_event(SessionEvent::Pairing(event), Vec::new(), entropy)?;
        Ok(Some(ceremony))
    }

    pub fn enrollee_pairing_approver_endpoint(
        &self,
    ) -> Result<Option<(EndpointId, EnrolleePairingPhase)>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        Ok(self
            .pairing
            .enrollee()
            .map(|s| (s.approver_endpoint, s.phase)))
    }

    pub fn enrollee_pairing_hello(&self) -> Result<PairingEnrolleeHello, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        let state = self
            .pairing
            .enrollee()
            .ok_or(IntentError::UnknownPairingCeremony)?;
        if state.phase == EnrolleePairingPhase::Rejected {
            return Err(IntentError::PairingRejected);
        }
        Ok(PairingEnrolleeHello {
            ceremony: state.ceremony,
            protocol_profile: state.protocol_profile,
            identity_profile: state.identity_profile,
            user: state.offer_user,
            approver: state.approver,
            registration: state.registration.clone(),
            enrollee_challenge: state.enrollee_challenge,
        })
    }

    pub fn prove_enrollee_pairing(
        &self,
        connection: &AuthenticatedConnection,
        challenge: &PairingApproverChallenge,
    ) -> Result<(PairingTranscript, PairingEnrolleeProof), IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        let state = self
            .pairing
            .enrollee()
            .ok_or(IntentError::UnknownPairingCeremony)?;
        if state.phase == EnrolleePairingPhase::Rejected {
            return Err(IntentError::PairingRejected);
        }
        let stored = StoredEnrolleeOffer::load(&self.store, state.ceremony)?
            .ok_or(IntentError::UnknownPairingCeremony)?;
        let signing = self.load_pre_enrollment_device_key(state.registration.subject)?;
        let hello = self.enrollee_pairing_hello()?;
        let proof = prove_pairing_enrollee(connection, &stored.offer, &hello, challenge, &signing)?;
        Ok((proof.transcript.clone(), proof))
    }

    pub fn verify_enrollee_pairing_approver(
        &mut self,
        connection: &AuthenticatedConnection,
        expected: &PairingTranscript,
        proof: &PairingApproverProof,
        entropy: &mut impl EntropySource,
    ) -> Result<EnrolleePairingStatus, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        let state = self
            .pairing
            .enrollee()
            .ok_or(IntentError::UnknownPairingCeremony)?
            .clone();
        if state.phase == EnrolleePairingPhase::Rejected {
            return Err(IntentError::PairingRejected);
        }
        if expected.ceremony != state.ceremony {
            return Err(IntentError::PairingCeremonyConflict);
        }
        verify_pairing_approver_proof(connection, expected, proof)?;
        if state.phase == EnrolleePairingPhase::Initialized {
            let event = PairingEvent::VerifyEnrolleeApprover {
                ceremony: state.ceremony,
            };
            self.pairing.apply(&event, &self.kernel)?;
            self.persist_event(SessionEvent::Pairing(event), Vec::new(), entropy)?;
        }
        Ok(self
            .pairing
            .enrollee()
            .ok_or(IntentError::UnknownPairingCeremony)?
            .status())
    }

    pub fn apply_enrollee_pairing_poll(
        &mut self,
        response: PairingPollResponse,
        entropy: &mut impl EntropySource,
    ) -> Result<EnrolleePairingOutcome, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        let state = self
            .pairing
            .enrollee()
            .ok_or(IntentError::UnknownPairingCeremony)?
            .clone();
        if state.phase == EnrolleePairingPhase::Enrolled {
            return Ok(EnrolleePairingOutcome::Enrolled(state.registration.subject));
        }
        if state.phase == EnrolleePairingPhase::Rejected {
            return Ok(EnrolleePairingOutcome::Rejected);
        }
        match response {
            PairingPollResponse::PendingApproval => Ok(EnrolleePairingOutcome::PendingApproval),
            PairingPollResponse::PendingManagementHost { host } => {
                Ok(EnrolleePairingOutcome::PendingManagementHost { host })
            }
            PairingPollResponse::Rejected => {
                let event = PairingEvent::RejectEnrollee {
                    ceremony: state.ceremony,
                };
                self.pairing.apply(&event, &self.kernel)?;
                self.persist_event(SessionEvent::Pairing(event), Vec::new(), entropy)?;
                Ok(EnrolleePairingOutcome::Rejected)
            }
            PairingPollResponse::Enrolled { controls } => {
                let identity =
                    replay_user_identity(&controls, state.offer_user, state.identity_profile)?;
                if identity.status() == ControlStatus::Fork {
                    return Err(RuleError::ControlFork.into());
                }
                identity.historical_device(state.approver)?;
                let device = identity.current_device(state.registration.subject.device)?;
                if device.registration() != &state.registration {
                    return Err(IntentError::InvalidPairingCeremony);
                }
                self.apply_verified_user_controls(
                    state.offer_user,
                    state.identity_profile,
                    &controls,
                    entropy,
                )?;
                let subject = state.registration.subject;
                let signing = self.local_device_key(subject)?;
                self.kernel()?.authenticate(subject, &signing)?;
                self.kernel()?.check_private_key_observation(
                    subject,
                    LocalPrivateKeyId::Receiving(state.registration.receiving_public_key),
                )?;
                let _: HpkeReceivingKey = PrivateKeyBinding {
                    subject,
                    key: LocalPrivateKeyId::Receiving(state.registration.receiving_public_key),
                }
                .load(&self.store)?
                .ok_or(IntentError::UnknownPrivateKey)?;

                let event = PairingEvent::CompleteEnrollee {
                    ceremony: state.ceremony,
                };
                self.pairing.apply(&event, &self.kernel)?;
                self.persist_event(SessionEvent::Pairing(event), Vec::new(), entropy)?;
                Ok(EnrolleePairingOutcome::Enrolled(subject))
            }
        }
    }

    fn load_pre_enrollment_device_key(
        &self,
        subject: Subject,
    ) -> Result<DeviceSigningKey, IntentError> {
        PrivateKeyBinding {
            subject,
            key: LocalPrivateKeyId::DeviceSigning(subject.device),
        }
        .load(&self.store)?
        .ok_or(IntentError::UnknownPrivateKey)
    }
}
