use protocol_crypto::{
    CeremonySecret, DeviceSigner, DeviceSigningPurpose, SigningDomain, verify_ed25519_signature,
};
use protocol_types::ProtocolProfileId;
use protocol_types::codec::WireValue;
use protocol_types::replication::SessionRole;

use super::AuthenticatedConnection;
use crate::identity::DeviceRegistration;
use crate::replication::{PairingApproverProof, PairingEnrolleeProof};
use crate::{Caller, ControlStatus, Kernel, RuleError};

impl Kernel {
    /// Verify the un-enrolled `Enrollee`'s pairing proof against this open
    /// responder connection, active user identity, and `CeremonySecret`, then
    /// counter-sign `PairingApproverProof` with this local device key.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn verify_pairing_enrollee_proof(
        &self,
        caller: &Caller,
        connection: &AuthenticatedConnection,
        secret: &CeremonySecret,
        expected_profile: ProtocolProfileId,
        approver_challenge: [u8; 32],
        proof: &PairingEnrolleeProof,
        signer: &impl DeviceSigner,
    ) -> Result<(DeviceRegistration, PairingApproverProof), RuleError> {
        self.check_caller(caller)?;
        if signer.device_id() != caller.subject.device {
            return Err(RuleError::WrongSubject);
        }
        let binding = connection
            .binding
            .as_ref()
            .filter(|b| b.is_open())
            .ok_or(RuleError::StaleGeneration)?;
        if binding.role != SessionRole::Responder {
            return Err(RuleError::WrongScope);
        }
        if binding.local == binding.peer {
            return Err(RuleError::WrongSubject);
        }

        let transcript = &proof.transcript;
        if transcript.ceremony != secret.pairing_ceremony_id()
            || transcript.protocol_profile != expected_profile
            || transcript.approver_endpoint != binding.local
            || transcript.approver_challenge != approver_challenge
            || transcript.registration.endpoint != binding.peer
        {
            return Err(RuleError::WrongScope);
        }
        if transcript.user != caller.subject.user
            || transcript.approver.subject != caller.subject
            || transcript.registration.subject.user != caller.subject.user
        {
            return Err(RuleError::WrongSubject);
        }

        let identity = self.identity(caller.subject.user)?;
        if identity.status() == ControlStatus::Fork {
            return Err(RuleError::ControlFork);
        }
        if transcript.identity_profile != identity.profile() {
            return Err(RuleError::WrongScope);
        }
        identity.historical_device(transcript.approver)?;
        identity.current_device(caller.subject.device)?;
        if identity.has_device(transcript.registration.subject.device) {
            return Err(RuleError::DuplicateDevice);
        }
        if transcript.registration.receiving_public_key == [0; 32] {
            return Err(RuleError::InvalidChange);
        }
        transcript.registration.verify(caller.subject.user)?;

        let canonical = transcript.to_canonical_bytes();
        secret.verify_pairing_mac(&canonical, &proof.ceremony_mac)?;
        verify_ed25519_signature(
            transcript.registration.subject.device.as_bytes(),
            SigningDomain::PairingAuthentication,
            &canonical,
            &proof.device_signature,
        )?;
        let approver_signature =
            signer.sign_device(DeviceSigningPurpose::PairingAuthentication, &canonical)?;
        if !binding.is_open() {
            return Err(RuleError::StaleGeneration);
        }
        Ok((
            transcript.registration.clone(),
            PairingApproverProof {
                transcript: transcript.clone(),
                approver_signature,
            },
        ))
    }
}
