use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use resource_crypto::VerifiedRecoveryMaterial;
use resource_types::recovery::RecoveryPublicKey;
use resource_types::{IdentityProfileId, UserControlId, UserId};

use super::sessions::SessionGuard;
use crate::identity::Identity;
use crate::kernel::ControlTransition;
use crate::lifetime::{Invalidated, Revision};
use crate::replication::{AuthenticatedConnection, ConnectionBinding};
use crate::{DeviceSession, Kernel, RuleError};

enum IntakeMode {
    Device {
        session: Weak<SessionGuard>,
        expected_local_generation: u64,
        peer_user: UserId,
        expected_peer_generation: u64,
        identity_revisions: [Revision; 2],
    },
    RecoveryBootstrap {
        profile: IdentityProfileId,
        public_key: RecoveryPublicKey,
        bootstrap: Revision,
    },
    RecoveryEstablished {
        expected_generation: u64,
        identity: Revision,
    },
}

/// Passive cancellation of one user-control intake's qualification context.
/// Ready asks the host to abandon and recheck the round, never to accept bytes.
#[must_use = "await or drop this disposable qualification notification"]
pub struct UserControlIntakeInvalidated {
    changes: [Option<Invalidated>; 5],
}

impl Future for UserControlIntakeInvalidated {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self
            .get_mut()
            .changes
            .iter_mut()
            .flatten()
            .any(|change| Pin::new(change).poll(cx).is_ready())
        {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

/// Qualification handle for one causal own-user reconciliation round.
/// Tracks this round's local preview without weakening DeviceSession checks or
/// granting domain, resource, key or backup access.
///
/// ```compile_fail
/// use resource_core::ReplicaUserControlIntake;
/// fn copy(intake: &ReplicaUserControlIntake) -> ReplicaUserControlIntake { intake.clone() }
/// ```
pub struct ReplicaUserControlIntake {
    instance: [u8; 32],
    lock: u64,
    kernel: Revision,
    user: UserId,
    connection: Weak<ConnectionBinding>,
    mode: IntakeMode,
    preview: Option<Identity>,
}

impl ReplicaUserControlIntake {
    pub fn user(&self) -> UserId {
        self.user
    }

    pub fn is_recovery_bootstrap(&self) -> bool {
        matches!(self.mode, IntakeMode::RecoveryBootstrap { .. })
    }

    pub fn expected_recovery_binding(&self) -> Option<(IdentityProfileId, RecoveryPublicKey)> {
        match self.mode {
            IntakeMode::RecoveryBootstrap {
                profile,
                public_key,
                ..
            } => Some((profile, public_key)),
            IntakeMode::Device { .. } | IntakeMode::RecoveryEstablished { .. } => None,
        }
    }

    pub fn preview_has_control(&self, id: UserControlId) -> bool {
        self.preview
            .as_ref()
            .is_some_and(|identity| identity.has_control(id))
    }

    pub fn invalidated(&self) -> UserControlIntakeInvalidated {
        let connection = self
            .connection
            .upgrade()
            .map(|binding| binding.closure.closed())
            .unwrap_or_else(Invalidated::expired);
        let changes = match &self.mode {
            IntakeMode::Device {
                session,
                identity_revisions,
                ..
            } => [
                Some(self.kernel.closed()),
                Some(connection),
                Some(
                    session
                        .upgrade()
                        .map(|guard| guard.lifetime.closed())
                        .unwrap_or_else(Invalidated::expired),
                ),
                Some(identity_revisions[0].closed()),
                Some(identity_revisions[1].closed()),
            ],
            IntakeMode::RecoveryBootstrap { bootstrap, .. } => [
                Some(self.kernel.closed()),
                Some(connection),
                Some(bootstrap.closed()),
                None,
                None,
            ],
            IntakeMode::RecoveryEstablished { identity, .. } => [
                Some(self.kernel.closed()),
                Some(connection),
                Some(identity.closed()),
                None,
                None,
            ],
        };
        UserControlIntakeInvalidated { changes }
    }

    /// Validate a sequence of topologically ready transitions against a snapshot
    /// of the intake's identity preview. Any error preserves the prior preview.
    pub fn try_preview_chain(
        &mut self,
        transitions: &[ControlTransition],
    ) -> Result<(), RuleError> {
        let mut next = self.preview.as_ref().map(Identity::clone_snapshot);
        for transition in transitions {
            match transition {
                ControlTransition::InitializeUser {
                    genesis,
                    expected_user,
                    expected_profile,
                } => {
                    if next.is_some() {
                        return Err(RuleError::NotAuthorized);
                    }
                    let IntakeMode::RecoveryBootstrap {
                        profile,
                        public_key,
                        ..
                    } = self.mode
                    else {
                        return Err(RuleError::NotAuthorized);
                    };
                    if *expected_user != self.user
                        || *expected_profile != profile
                        || genesis.recovery_public_key != public_key
                    {
                        return Err(RuleError::WrongScope);
                    }
                    next = Some(Identity::initialize(
                        genesis,
                        *expected_user,
                        *expected_profile,
                    )?);
                }
                ControlTransition::ObserveUser(record) => {
                    let predecessor = record.request.body.predecessor_id();
                    next.as_mut()
                        .ok_or(RuleError::MissingControl(predecessor))?
                        .observe(record)?;
                }
                ControlTransition::RecoverUser(recovery) => {
                    let selected = recovery.selected.object_id();
                    next.as_mut()
                        .ok_or(RuleError::MissingControl(selected))?
                        .recover(recovery)?;
                }
                _ => return Err(RuleError::WrongScope),
            }
        }
        self.preview = next;
        Ok(())
    }
}

impl Kernel {
    /// Qualify causal own-user reconciliation for an authenticated device
    /// session. Committing staged transitions preserves this round's preview
    /// while still ending the originating DeviceSession.
    pub fn open_replica_user_control_intake(
        &self,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<ReplicaUserControlIntake, RuleError> {
        let peer = self.check_device_session(session, connection)?;
        let user = session.local_subject().user;
        let local_identity = self.identity(user)?;
        let peer_identity = self.identity(peer.user)?;
        Ok(ReplicaUserControlIntake {
            instance: self.instance,
            lock: self.lock_generation,
            kernel: self.lifetime.revision().clone(),
            user,
            connection: session.guard.connection.clone(),
            mode: IntakeMode::Device {
                session: Arc::downgrade(&session.guard),
                expected_local_generation: local_identity.generation(),
                peer_user: peer.user,
                expected_peer_generation: peer_identity.generation(),
                identity_revisions: [
                    local_identity.revision().clone(),
                    peer_identity.revision().clone(),
                ],
            },
            preview: Some(local_identity.clone_snapshot()),
        })
    }

    /// Qualify causal user-control reconciliation under locally verified root
    /// material, either establishing an uninitialized anchor or advancing a
    /// known identity on an open non-loopback connection.
    pub fn open_recovery_user_control_intake(
        &self,
        material: &VerifiedRecoveryMaterial,
        connection: &AuthenticatedConnection,
    ) -> Result<ReplicaUserControlIntake, RuleError> {
        self.check_local_session(self.instance, self.lock_generation)?;
        let binding = connection
            .binding
            .as_ref()
            .filter(|binding| binding.is_open())
            .ok_or(RuleError::StaleGeneration)?;
        if binding.local == binding.peer {
            return Err(RuleError::WrongSubject);
        }
        let info = material.binding();
        let (mode, preview) = if let Some(identity) = self.identities.get(&info.user) {
            if identity.profile() != info.profile
                || identity.recovery_public_key() != info.public_key
            {
                return Err(RuleError::WrongScope);
            }
            (
                IntakeMode::RecoveryEstablished {
                    expected_generation: identity.generation(),
                    identity: identity.revision().clone(),
                },
                Some(identity.clone_snapshot()),
            )
        } else {
            (
                IntakeMode::RecoveryBootstrap {
                    profile: info.profile,
                    public_key: info.public_key,
                    bootstrap: self.user_bootstrap.revision().clone(),
                },
                None,
            )
        };
        Ok(ReplicaUserControlIntake {
            instance: self.instance,
            lock: self.lock_generation,
            kernel: self.lifetime.revision().clone(),
            user: info.user,
            connection: Arc::downgrade(binding),
            mode,
            preview,
        })
    }

    pub fn check_replica_user_control_intake(
        &self,
        intake: &ReplicaUserControlIntake,
        session: &DeviceSession,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        let IntakeMode::Device {
            session: expected_session,
            expected_local_generation,
            peer_user,
            expected_peer_generation,
            ..
        } = &intake.mode
        else {
            return Err(RuleError::WrongScope);
        };
        let binding = self.check_intake_binding(intake, connection)?;
        if !Arc::ptr_eq(
            &session
                .guard
                .connection
                .upgrade()
                .ok_or(RuleError::StaleGeneration)?,
            &binding,
        ) {
            return Err(RuleError::StaleGeneration);
        }
        let guard = expected_session
            .upgrade()
            .filter(|guard| Arc::ptr_eq(guard, &session.guard) && guard.lifetime.is_open())
            .ok_or(RuleError::StaleGeneration)?;
        let _ = guard;
        if self.identity(intake.user)?.generation() != *expected_local_generation {
            return Err(RuleError::StaleGeneration);
        }
        if *peer_user != intake.user
            && self.identity(*peer_user)?.generation() != *expected_peer_generation
        {
            return Err(RuleError::StaleGeneration);
        }
        Ok(())
    }

    pub fn check_recovery_user_control_intake(
        &self,
        intake: &ReplicaUserControlIntake,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        self.check_intake_binding(intake, connection)?;
        match &intake.mode {
            IntakeMode::RecoveryBootstrap { .. } => {
                if self.identities.contains_key(&intake.user) {
                    return Err(RuleError::StaleGeneration);
                }
                Ok(())
            }
            IntakeMode::RecoveryEstablished {
                expected_generation,
                ..
            } => {
                if self.identity(intake.user)?.generation() != *expected_generation {
                    return Err(RuleError::StaleGeneration);
                }
                Ok(())
            }
            IntakeMode::Device { .. } => Err(RuleError::WrongScope),
        }
    }

    /// Synchronize one committed step of this intake after ResourceSession
    /// commits an already-staged transition from the intake's cone.
    pub fn record_user_control_intake_commit(
        &self,
        intake: &mut ReplicaUserControlIntake,
    ) -> Result<(), RuleError> {
        self.check_local_session(intake.instance, intake.lock)?;
        let binding = intake
            .connection
            .upgrade()
            .filter(|binding| binding.is_open())
            .ok_or(RuleError::StaleGeneration)?;
        let _ = binding;
        match &mut intake.mode {
            IntakeMode::Device {
                session,
                expected_local_generation,
                peer_user,
                expected_peer_generation,
                identity_revisions,
            } => {
                let guard = session
                    .upgrade()
                    .filter(|guard| guard.lifetime.is_open())
                    .ok_or(RuleError::StaleGeneration)?;
                let _ = guard;
                let local = self.identity(intake.user)?;
                if local.generation()
                    != expected_local_generation
                        .checked_add(1)
                        .ok_or(RuleError::CounterExhausted)?
                {
                    return Err(RuleError::StaleGeneration);
                }
                *expected_local_generation = local.generation();
                identity_revisions[0] = local.revision().clone();
                if *peer_user == intake.user {
                    *expected_peer_generation = local.generation();
                    identity_revisions[1] = local.revision().clone();
                }
                Ok(())
            }
            IntakeMode::RecoveryBootstrap {
                profile,
                public_key,
                ..
            } => {
                let identity = self.identity(intake.user)?;
                if identity.generation() != 0
                    || identity.profile() != *profile
                    || identity.recovery_public_key() != *public_key
                {
                    return Err(RuleError::StaleGeneration);
                }
                intake.mode = IntakeMode::RecoveryEstablished {
                    expected_generation: 0,
                    identity: identity.revision().clone(),
                };
                Ok(())
            }
            IntakeMode::RecoveryEstablished {
                expected_generation,
                identity: revision,
                ..
            } => {
                let identity = self.identity(intake.user)?;
                if identity.generation()
                    != expected_generation
                        .checked_add(1)
                        .ok_or(RuleError::CounterExhausted)?
                {
                    return Err(RuleError::StaleGeneration);
                }
                *expected_generation = identity.generation();
                *revision = identity.revision().clone();
                Ok(())
            }
        }
    }

    fn check_intake_binding(
        &self,
        intake: &ReplicaUserControlIntake,
        connection: &AuthenticatedConnection,
    ) -> Result<Arc<ConnectionBinding>, RuleError> {
        self.check_local_session(intake.instance, intake.lock)?;
        let binding = intake
            .connection
            .upgrade()
            .filter(|binding| binding.is_open())
            .ok_or(RuleError::StaleGeneration)?;
        if !connection
            .binding
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &binding))
        {
            return Err(RuleError::StaleGeneration);
        }
        Ok(binding)
    }
}
