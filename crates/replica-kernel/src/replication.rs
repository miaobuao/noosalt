//! Trusted transport boundary. A connection is not a Space authorization.

use std::sync::{Arc, Weak};

use protocol_crypto::{
    RecoverySigner, RecoverySigningPurpose, SigningDomain, verify_ed25519_signature,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::replication::{RecoverySessionChallenge, RecoverySessionProof, SessionRole};
use protocol_types::{EndpointId, ProtocolProfileId};

pub use crate::lifetime::Invalidated as ConnectionClosed;
use crate::lifetime::{Invalidated, Lifetime};
use crate::{ControlEvidence, RuleError};

mod catalog;
pub use catalog::{
    DisclosedResourceEntry, ReplicaDomainCatalogRequest, ReplicaDomainCatalogResponse,
    ReplicaUserCatalogRequest, ReplicaUserCatalogResponse, UserDomainAnchor,
};
mod domain_control;
pub use domain_control::ReplicaDomainControlResponse;
mod domain_seal;
pub use domain_seal::ReplicaDomainSealResponse;
mod key_shard;
pub use key_shard::ReplicaKeyShardResponse;
mod invitation;
pub use invitation::{
    DomainInvitationV1, InvitationChallenge, InvitationClaimRequest, InvitationClaimResponse,
    InvitationHello, InvitationTranscript, prove_invitation_claim, verify_invitation_claim,
};
mod management;
pub use management::{ManagementSubmitRequest, ManagementSubmitResponse};
mod pairing;
pub use pairing::{
    PairingApproverChallenge, PairingApproverProof, PairingEnrolleeHello, PairingEnrolleeProof,
    PairingOfferV1, PairingPollRequest, PairingPollResponse, PairingTranscript,
    prove_pairing_enrollee, verify_pairing_approver_proof,
};
mod public_read;
pub use public_read::PublicReadResponse;
mod user_control;
pub use user_control::{
    RecoveryUserControlResponse, ReplicaDomainUserControlResponse, ReplicaUserControlResponse,
};

pub(super) fn encode_evidences(encoder: &mut Encoder, items: &[ControlEvidence]) {
    encoder.array(items.len() as u64);
    for item in items {
        item.encode(encoder);
    }
}

pub(super) fn decode_evidences(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<ControlEvidence>, DecodeError> {
    let mut items = Vec::new();
    for _ in 0..decoder.array_len()? {
        items.push(ControlEvidence::decode(decoder)?);
    }
    Ok(items)
}

pub(super) fn decode_user_evidences(
    decoder: &mut Decoder<'_>,
) -> Result<Vec<ControlEvidence>, DecodeError> {
    let items = decode_evidences(decoder)?;
    if items.iter().any(|item| {
        !matches!(
            item,
            ControlEvidence::UserGenesis(_)
                | ControlEvidence::UserControl(_)
                | ControlEvidence::UserRecovery(_)
        )
    }) {
        return Err(DecodeError::InvalidValue);
    }
    Ok(items)
}

pub(super) fn encode_control_envelope(
    encoder: &mut Encoder,
    tag: u64,
    write: impl FnOnce(&mut Encoder),
) {
    encoder.array(3);
    SchemaVersion.encode(encoder);
    encoder.unsigned(tag);
    write(encoder);
}

pub(super) fn decode_control_envelope_tag(decoder: &mut Decoder<'_>) -> Result<u64, DecodeError> {
    decoder.array(3)?;
    SchemaVersion::decode(decoder)?;
    decoder.unsigned()
}

/// A trusted adapter's observation of one authenticated, encrypted connection.
///
/// Construct once per real connection, from its actual endpoints and direction,
/// never from a peer's wire claims. The kernel independently qualifies device
/// or recovery proofs; it does not verify transport cryptography. Dropping or
/// closing this observation invalidates its pending and established sessions.
///
/// ```compile_fail
/// use replica_kernel::replication::AuthenticatedConnection;
/// fn copy(connection: &AuthenticatedConnection) -> AuthenticatedConnection {
///     connection.clone()
/// }
/// ```
pub struct AuthenticatedConnection {
    pub(crate) binding: Option<Arc<ConnectionBinding>>,
}

pub(crate) struct ConnectionBinding {
    pub local: EndpointId,
    pub peer: EndpointId,
    pub role: SessionRole,
    pub(crate) closure: Lifetime,
}

impl ConnectionBinding {
    pub fn is_open(&self) -> bool {
        self.closure.is_open()
    }

    fn close(&self) {
        self.closure.close();
    }
}

/// Fail-closed lifetime guard for a transport's closure watcher. Create it
/// before starting the watcher and move it into that future. Completion,
/// cancellation and dropping an unpolled future all revoke the observation.
/// It holds only a weak link: it cannot keep the connection alive, reopen it
/// or grant permission. Multiple guards are allowed; dropping any closes it.
///
/// ```compile_fail
/// use replica_kernel::replication::ConnectionCloseGuard;
/// fn copy(guard: &ConnectionCloseGuard) -> ConnectionCloseGuard { guard.clone() }
/// ```
#[must_use = "move this guard into the transport watcher; dropping it closes the observation"]
pub struct ConnectionCloseGuard {
    binding: Weak<ConnectionBinding>,
}

impl Drop for ConnectionCloseGuard {
    fn drop(&mut self) {
        if let Some(binding) = self.binding.upgrade() {
            binding.close();
        }
    }
}

impl AuthenticatedConnection {
    pub fn new(local: EndpointId, peer: EndpointId, role: SessionRole) -> Self {
        Self {
            binding: Some(Arc::new(ConnectionBinding {
                local,
                peer,
                role,
                closure: Lifetime::default(),
            })),
        }
    }

    /// A watcher may invalidate this observation while the host borrows it for
    /// a kernel/service call. It needs neither a mutable borrow nor a cloned
    /// observation. A guard from an already closed owner cannot revive it.
    pub fn close_on_drop(&self) -> ConnectionCloseGuard {
        ConnectionCloseGuard {
            binding: self
                .binding
                .as_ref()
                .map(Arc::downgrade)
                .unwrap_or_default(),
        }
    }

    /// Wait for this exact trusted observation to close, including when its
    /// transport watcher is cancelled. This weak, runtime-independent future
    /// holds no connection or kernel borrow and grants no access. Readiness
    /// stays latched; dropping the future unregisters only this notification.
    pub fn closed(&self) -> ConnectionClosed {
        self.binding
            .as_ref()
            .map(|binding| binding.closure.closed())
            .unwrap_or_else(Invalidated::expired)
    }

    pub fn close(&mut self) {
        if let Some(binding) = self.binding.take() {
            // Temporary validation borrows must not extend the connection's
            // lifetime after its transport owner closes or drops it.
            binding.close();
        }
    }
}

#[cfg(test)]
mod tests;

/// Sign a verifier's recovery challenge only after checking that it binds to
/// this open, non-loopback connection, expected profile and root signer.
/// Requires neither a kernel nor a registered device.
pub fn prove_recovery_session(
    connection: &AuthenticatedConnection,
    expected_profile: ProtocolProfileId,
    challenge: &RecoverySessionChallenge,
    signer: &impl RecoverySigner,
) -> Result<RecoverySessionProof, RuleError> {
    let binding = connection
        .binding
        .as_ref()
        .filter(|binding| binding.is_open())
        .ok_or(RuleError::StaleGeneration)?;
    if binding.local == binding.peer {
        return Err(RuleError::WrongSubject);
    }
    if challenge.user != signer.user_id() {
        return Err(RuleError::WrongSubject);
    }
    if challenge.profile != expected_profile
        || challenge.prover != binding.local
        || challenge.verifier != binding.peer
        || challenge.verifier_role != binding.role.peer()
    {
        return Err(RuleError::WrongScope);
    }
    let body = challenge.to_canonical_bytes();
    let signature = signer.sign_recovery(RecoverySigningPurpose::SessionAuthentication, &body)?;
    verify_ed25519_signature(
        challenge.user.as_bytes(),
        SigningDomain::RecoveryAuthentication,
        &body,
        &signature,
    )?;
    if !binding.is_open() {
        return Err(RuleError::StaleGeneration);
    }
    Ok(RecoverySessionProof {
        challenge: challenge.clone(),
        signature,
    })
}

impl Drop for AuthenticatedConnection {
    fn drop(&mut self) {
        self.close();
    }
}
