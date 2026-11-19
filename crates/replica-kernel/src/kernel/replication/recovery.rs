use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use protocol_crypto::{EntropySource, SigningDomain, verify_ed25519_signature};
use protocol_types::replication::{RecoverySessionChallenge, RecoverySessionProof};
use protocol_types::{CanonicalSet, ProtocolProfileId, UserControlId, UserId};

use crate::lifetime::{Invalidated, Lifetime, Revision};
use crate::replication::{AuthenticatedConnection, ConnectionBinding};
use crate::{Kernel, RuleError};

struct RecoveryGuard {
    instance: [u8; 32],
    lock: u64,
    user: UserId,
    profile: ProtocolProfileId,
    generation: u64,
    kernel: Revision,
    identity: Revision,
    connection: Weak<ConnectionBinding>,
    lifetime: Lifetime,
}

impl RecoveryGuard {
    fn invalidated(&self) -> RecoverySessionInvalidated {
        RecoverySessionInvalidated {
            changes: [
                self.kernel.closed(),
                self.identity.closed(),
                self.lifetime.closed(),
                self.connection
                    .upgrade()
                    .map(|binding| binding.closure.closed())
                    .unwrap_or_else(Invalidated::expired),
            ],
        }
    }
}

/// Passive cancellation only; it neither retains nor recreates qualification.
#[must_use = "await or drop this disposable recovery qualification notification"]
pub struct RecoverySessionInvalidated {
    changes: [Invalidated; 4],
}

impl Future for RecoverySessionInvalidated {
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

/// One fresh challenge. Every completion attempt consumes it, even on failure.
pub struct RecoverySessionStart {
    guard: RecoveryGuard,
    challenge: RecoverySessionChallenge,
}

impl RecoverySessionStart {
    pub fn challenge(&self) -> &RecoverySessionChallenge {
        &self.challenge
    }

    pub fn invalidated(&self) -> RecoverySessionInvalidated {
        self.guard.invalidated()
    }
}

/// Root possession for this user's own control originals and held ciphertext
/// custody bundles only. No Caller, device admission, domain rights, live
/// backup mutation or control acceptance follows.
///
/// ```compile_fail
/// use replica_kernel::RecoverySession;
/// fn copy(session: &RecoverySession) -> RecoverySession { session.clone() }
/// ```
pub struct RecoverySession {
    guard: RecoveryGuard,
}

impl RecoverySession {
    /// Bound protocol metadata; every use still requires kernel qualification.
    pub fn profile(&self) -> ProtocolProfileId {
        self.guard.profile
    }

    pub fn invalidated(&self) -> RecoverySessionInvalidated {
        self.guard.invalidated()
    }

    pub fn close(&mut self) {
        self.guard.lifetime.close();
    }
}

impl Drop for RecoverySession {
    fn drop(&mut self) {
        self.close();
    }
}

impl Kernel {
    /// Trusted host chooses the expected user and protocol. This works without
    /// a registered requester or a unique control head, including during forks.
    pub fn begin_recovery_session(
        &self,
        connection: &AuthenticatedConnection,
        profile: ProtocolProfileId,
        user: UserId,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoverySessionStart, RuleError> {
        self.check_local_session(self.instance, self.lock_generation)?;
        let identity = self.identity(user)?;
        let binding = connection
            .binding
            .as_ref()
            .filter(|binding| binding.is_open())
            .ok_or(RuleError::StaleGeneration)?;
        if binding.local == binding.peer {
            return Err(RuleError::WrongSubject);
        }
        let mut challenge = [0; 32];
        let generated = entropy.fill_256_bits(&mut challenge);
        if !binding.is_open() {
            return Err(RuleError::StaleGeneration);
        }
        generated.map_err(|_| protocol_crypto::CryptoError::EntropyUnavailable)?;
        Ok(RecoverySessionStart {
            guard: RecoveryGuard {
                instance: self.instance,
                lock: self.lock_generation,
                user,
                profile,
                generation: identity.generation(),
                kernel: self.lifetime.revision().clone(),
                identity: identity.revision().clone(),
                connection: Arc::downgrade(binding),
                lifetime: Lifetime::default(),
            },
            challenge: RecoverySessionChallenge {
                profile,
                user,
                verifier: binding.local,
                prover: binding.peer,
                verifier_role: binding.role,
                challenge,
            },
        })
    }

    pub fn finish_recovery_session(
        &self,
        start: RecoverySessionStart,
        proof: &RecoverySessionProof,
    ) -> Result<RecoverySession, RuleError> {
        self.check_recovery_guard(&start.guard)?;
        if proof.challenge != start.challenge {
            return Err(RuleError::WrongScope);
        }
        verify_ed25519_signature(
            start.guard.user.as_bytes(),
            SigningDomain::RecoveryAuthentication,
            &proof.body_bytes(),
            &proof.signature,
        )?;
        self.check_recovery_guard(&start.guard)?;
        Ok(RecoverySession { guard: start.guard })
    }

    pub fn check_recovery_session(
        &self,
        session: &RecoverySession,
        connection: &AuthenticatedConnection,
    ) -> Result<UserId, RuleError> {
        let binding = self.check_recovery_guard(&session.guard)?;
        if !connection
            .binding
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &binding))
        {
            return Err(RuleError::StaleGeneration);
        }
        Ok(session.guard.user)
    }

    /// All currently known identity heads, including forked branches.
    /// Grants neither later output qualification nor control acceptance.
    pub fn recovery_user_control_heads(
        &self,
        session: &RecoverySession,
        connection: &AuthenticatedConnection,
    ) -> Result<CanonicalSet<UserControlId>, RuleError> {
        let user = self.check_recovery_session(session, connection)?;
        Ok(self.identity(user)?.heads())
    }

    /// Recheck before every actual output, including after IO/backpressure.
    pub fn check_recovery_user_control(
        &self,
        session: &RecoverySession,
        connection: &AuthenticatedConnection,
        user: UserId,
        control: UserControlId,
    ) -> Result<(), RuleError> {
        if self.check_recovery_session(session, connection)? != user
            || !self.identity(user)?.has_control(control)
        {
            return Err(RuleError::NotAuthorized);
        }
        Ok(())
    }

    fn check_recovery_guard(
        &self,
        guard: &RecoveryGuard,
    ) -> Result<Arc<ConnectionBinding>, RuleError> {
        self.check_local_session(guard.instance, guard.lock)?;
        let binding = guard
            .connection
            .upgrade()
            .ok_or(RuleError::StaleGeneration)?;
        if !guard.lifetime.is_open()
            || !binding.is_open()
            || self.identity(guard.user)?.generation() != guard.generation
        {
            return Err(RuleError::StaleGeneration);
        }
        Ok(binding)
    }
}
