use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use protocol_crypto::{
    DeviceSigner, DeviceSigningPurpose, EntropySource, SigningDomain, verify_ed25519_signature,
};
use protocol_types::replication::{
    DeviceSessionHello, DeviceSessionProof, DeviceSessionTranscript, SessionParty, SessionRole,
};
use protocol_types::{Ed25519Signature, ProtocolProfileId, UserId};

use crate::lifetime::{Invalidated, Lifetime, Revision};
use crate::replication::{AuthenticatedConnection, ConnectionBinding};
use crate::{Caller, Kernel, RuleError, Subject};

pub(super) struct SessionGuard {
    instance: [u8; 32],
    lock: u64,
    local: Subject,
    peer: Subject,
    profile: ProtocolProfileId,
    identities: [u64; 2],
    kernel: Revision,
    identity_revisions: [Revision; 2],
    pub(super) connection: Weak<ConnectionBinding>,
    pub(super) lifetime: Lifetime,
}

impl SessionGuard {
    pub(super) fn profile(&self) -> ProtocolProfileId {
        self.profile
    }

    pub(super) fn local(&self) -> Subject {
        self.local
    }

    fn invalidated(&self) -> DeviceSessionInvalidated {
        DeviceSessionInvalidated {
            changes: [
                self.kernel.closed(),
                self.identity_revisions[0].closed(),
                self.identity_revisions[1].closed(),
                self.lifetime.closed(),
                self.connection
                    .upgrade()
                    .map(|binding| binding.closure.closed())
                    .unwrap_or_else(Invalidated::expired),
            ],
        }
    }
}

/// Passive cancellation of one original device qualification: its kernel,
/// lock, both participant identities, session owner and trusted connection.
/// It retains none of those owners and grants no resource rights. Ready only
/// asks the host to abandon/recheck the attempt; it cannot restore a session.
#[must_use = "await or drop this disposable device qualification notification"]
pub struct DeviceSessionInvalidated {
    changes: [Invalidated; 5],
}

impl Future for DeviceSessionInvalidated {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self
            .get_mut()
            .changes
            .iter_mut()
            .any(|change| Pin::new(change).poll(cx).is_ready())
        {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// One local fresh challenge, tied to a live connection and trusted identities.
/// Consumed even if proof preparation fails; public hello bytes cannot rebuild it.
pub struct DeviceSessionStart {
    guard: SessionGuard,
    hello: DeviceSessionHello,
}

impl DeviceSessionStart {
    pub fn hello(&self) -> &DeviceSessionHello {
        &self.hello
    }

    /// Watches this original attempt, including after successful prove/finish.
    /// Dropping the notification neither cancels nor keeps the attempt alive.
    pub fn invalidated(&self) -> DeviceSessionInvalidated {
        self.guard.invalidated()
    }
}

/// The local device has signed both challenges; peer possession is still unproven.
/// Consumed on every completion attempt, including a rejected peer proof.
pub struct PendingDeviceSession {
    guard: SessionGuard,
    proof: DeviceSessionProof,
}

impl PendingDeviceSession {
    pub fn proof(&self) -> &DeviceSessionProof {
        &self.proof
    }

    pub fn invalidated(&self) -> DeviceSessionInvalidated {
        self.guard.invalidated()
    }
}

/// Runtime-only peer authentication, not a Caller, domain role or read capability.
///
/// ```compile_fail
/// use replica_kernel::DeviceSession;
/// fn copy(session: &DeviceSession) -> DeviceSession { session.clone() }
/// ```
pub struct DeviceSession {
    pub(super) guard: Arc<SessionGuard>,
}

impl DeviceSession {
    /// Bound claim metadata; use Kernel::check_device_session before use.
    pub fn profile(&self) -> ProtocolProfileId {
        self.guard.profile
    }

    /// Device authentication only, not a domain/control/resource watch.
    /// Every actual use still requires the original kernel checks.
    pub fn invalidated(&self) -> DeviceSessionInvalidated {
        self.guard.invalidated()
    }

    /// Stop all views issued from this session without closing the transport.
    pub fn close(&mut self) {
        self.guard.lifetime.close();
    }

    /// Bound local claim, not current authority. Check this device session
    /// against its original kernel and connection before using the claim.
    pub fn local_subject(&self) -> Subject {
        self.guard.local
    }
}

impl Drop for DeviceSession {
    fn drop(&mut self) {
        self.close();
    }
}

impl Kernel {
    /// The profile and expected peer come from trusted local configuration and
    /// identity bootstrap, not an unqualified remote identity announcement.
    pub fn begin_device_session(
        &self,
        caller: &Caller,
        connection: &AuthenticatedConnection,
        profile: ProtocolProfileId,
        peer: Subject,
        entropy: &mut impl EntropySource,
    ) -> Result<DeviceSessionStart, RuleError> {
        self.check_caller_local(caller)?;
        let binding = connection
            .binding
            .as_ref()
            .ok_or(RuleError::StaleGeneration)?;
        if !binding.is_open() {
            return Err(RuleError::StaleGeneration);
        }
        let local = self.current_subject(caller.subject)?;
        let remote = self.current_subject(peer)?;
        if caller.subject == peer || binding.local == binding.peer {
            return Err(RuleError::WrongSubject);
        }
        if local.registration().endpoint != binding.local
            || remote.registration().endpoint != binding.peer
        {
            return Err(RuleError::WrongScope);
        }
        let mut challenge = [0; 32];
        let generated = entropy.fill_256_bits(&mut challenge);
        if !binding.is_open() {
            return Err(RuleError::StaleGeneration);
        }
        generated.map_err(|_| protocol_crypto::CryptoError::EntropyUnavailable)?;
        let identities = [
            self.identity(caller.subject.user)?,
            self.identity(peer.user)?,
        ];
        Ok(DeviceSessionStart {
            guard: SessionGuard {
                instance: self.instance,
                lock: self.lock_generation,
                local: caller.subject,
                peer,
                profile,
                identities: identities.map(|identity| identity.generation()),
                kernel: self.lifetime.revision().clone(),
                identity_revisions: identities.map(|identity| identity.revision().clone()),
                connection: Arc::downgrade(binding),
                lifetime: Lifetime::default(),
            },
            hello: DeviceSessionHello {
                profile,
                role: binding.role,
                party: SessionParty {
                    subject: caller.subject,
                    endpoint: binding.local,
                    challenge,
                },
            },
        })
    }

    pub fn prove_device_session(
        &self,
        start: DeviceSessionStart,
        peer: &DeviceSessionHello,
        signer: &impl DeviceSigner,
    ) -> Result<PendingDeviceSession, RuleError> {
        let binding = self.check_session_guard(&start.guard)?;
        if peer.party.subject != start.guard.peer || signer.device_id() != start.guard.local.device
        {
            return Err(RuleError::WrongSubject);
        }
        if peer.profile != start.hello.profile
            || peer.role != binding.role.peer()
            || peer.party.endpoint != binding.peer
        {
            return Err(RuleError::WrongScope);
        }
        let (initiator, responder) = match binding.role {
            SessionRole::Initiator => (start.hello.party, peer.party.clone()),
            SessionRole::Responder => (peer.party.clone(), start.hello.party),
        };
        let mut proof = DeviceSessionProof {
            transcript: DeviceSessionTranscript {
                profile: start.hello.profile,
                initiator,
                responder,
            },
            role: binding.role,
            signature: Ed25519Signature::from_bytes([0; 64]),
        };
        let body = proof.body_bytes();
        proof.signature = signer.sign_device(DeviceSigningPurpose::SessionAuthentication, &body)?;
        verify_ed25519_signature(
            start.guard.local.device.as_bytes(),
            SigningDomain::SessionAuthentication,
            &body,
            &proof.signature,
        )?;
        // Signing may call an external key host while the connection closes.
        self.check_session_guard(&start.guard)?;
        Ok(PendingDeviceSession {
            guard: start.guard,
            proof,
        })
    }

    pub fn finish_device_session(
        &self,
        pending: PendingDeviceSession,
        peer: &DeviceSessionProof,
    ) -> Result<DeviceSession, RuleError> {
        let binding = self.check_session_guard(&pending.guard)?;
        if peer.role != binding.role.peer() || peer.transcript != pending.proof.transcript {
            return Err(RuleError::WrongScope);
        }
        verify_ed25519_signature(
            pending.guard.peer.device.as_bytes(),
            SigningDomain::SessionAuthentication,
            &peer.body_bytes(),
            &peer.signature,
        )?;
        self.check_session_guard(&pending.guard)?;
        Ok(DeviceSession {
            guard: Arc::new(pending.guard),
        })
    }

    /// Recheck the exact connection, both participant revisions and local lock.
    /// No domain membership, inventory, content or key permission is established.
    pub fn check_device_session(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<Subject, RuleError> {
        self.check_bound_device_session(&session.guard, connection)
    }

    pub(super) fn check_device_session_after_own_user_commit(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
        user: UserId,
    ) -> Result<Subject, RuleError> {
        let guard = &session.guard;
        self.check_local_session(guard.instance, guard.lock)?;
        let binding = guard
            .connection
            .upgrade()
            .ok_or(RuleError::StaleGeneration)?;
        if !guard.lifetime.is_open()
            || !binding.is_open()
            || !connection
                .binding
                .as_ref()
                .is_some_and(|current| Arc::ptr_eq(current, &binding))
        {
            return Err(RuleError::StaleGeneration);
        }
        if guard.local.user != user || guard.peer.user != user {
            return Err(RuleError::WrongScope);
        }
        let identity = self.identity(user)?;
        identity.current_device(guard.local.device)?;
        identity.current_device(guard.peer.device)?;
        if guard.identities[0] != guard.identities[1]
            || identity.generation()
                != guard.identities[0]
                    .checked_add(1)
                    .ok_or(RuleError::StaleGeneration)?
        {
            return Err(RuleError::StaleGeneration);
        }
        Ok(guard.peer)
    }

    pub(super) fn check_bound_device_session(
        &self,
        guard: &SessionGuard,
        connection: &AuthenticatedConnection,
    ) -> Result<Subject, RuleError> {
        let binding = self.check_session_guard(guard)?;
        if !connection
            .binding
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &binding))
        {
            return Err(RuleError::StaleGeneration);
        }
        Ok(guard.peer)
    }

    fn session_identities(&self, local: Subject, peer: Subject) -> Result<[u64; 2], RuleError> {
        Ok([
            self.identity(local.user)?.generation(),
            self.identity(peer.user)?.generation(),
        ])
    }

    fn check_session_guard(
        &self,
        guard: &SessionGuard,
    ) -> Result<Arc<ConnectionBinding>, RuleError> {
        self.check_local_session(guard.instance, guard.lock)?;
        let binding = guard
            .connection
            .upgrade()
            .ok_or(RuleError::StaleGeneration)?;
        if !guard.lifetime.is_open()
            || !binding.is_open()
            || self.session_identities(guard.local, guard.peer)? != guard.identities
        {
            return Err(RuleError::StaleGeneration);
        }
        Ok(binding)
    }
}
