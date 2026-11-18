use super::*;
use crate::{
    EnrolleePairingPhase, EnrolleePairingStatus, RecoveryMaterial, UserSetupIdentity,
    UserSetupStatus,
};
use resource_types::EndpointId;

/// Explicitly continue a recorded initial recovery ceremony or its original
/// local-identity handoff. The request itself grants no member Caller.
///
/// ```compile_fail
/// use resource_service::UserSetupUnlockAttempt;
/// fn copy(attempt: &UserSetupUnlockAttempt) -> UserSetupUnlockAttempt { attempt.clone() }
/// ```
#[must_use = "return the attempt with the platform result, or cancel it"]
pub struct UserSetupUnlockAttempt {
    store: LocalStoreId,
    marker: Arc<()>,
}

impl UserSetupUnlockAttempt {
    pub fn store_id(&self) -> LocalStoreId {
        self.store
    }
}

impl<R: Repository> ResourceHost<R> {
    /// Finish the original setup through the shared product service and adopt
    /// only its currently qualified software signer. No root or private keys
    /// are returned to the UI, and no second completion transaction is added.
    pub fn initialize_user_setup(
        &mut self,
        material: &RecoveryMaterial,
        endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<UserSetupIdentity, HostError> {
        let Some(HostStorage::Live(session)) = &mut self.storage else {
            return Err(HostError::Locked);
        };
        if session.is_locked() {
            return Err(HostError::Locked);
        }
        let identity = session.initialize_user_setup(material, endpoint, entropy)?;
        let (_, device) = Self::restore_local_device(session, identity.subject)?;
        self.local_device = Some(Box::new(device));
        Ok(identity)
    }

    /// Explicit trusted setup assembly, never ordinary automatic unlock. Only
    /// the original K_store may be unsealed; no new installation or root is
    /// created when the encrypted setup observation is absent or inconsistent.
    pub fn begin_user_setup_unlock(&mut self) -> Result<UserSetupUnlockAttempt, HostError> {
        match self.lock_state() {
            HostLockState::Unlocked => return Err(HostError::AlreadyUnlocked),
            HostLockState::LockedPendingCleanup => return Err(HostError::CleanupRequired),
            HostLockState::Locked => {}
        }
        let marker = Arc::new(());
        self.attempt = Some(Arc::clone(&marker));
        Ok(UserSetupUnlockAttempt {
            store: self.store_id(),
            marker,
        })
    }

    pub fn cancel_user_setup_unlock(
        &mut self,
        attempt: &UserSetupUnlockAttempt,
    ) -> Result<(), HostError> {
        self.check_attempt_marker(&attempt.marker)?;
        self.attempt = None;
        Ok(())
    }

    /// Reuse the ordinary storage replay and failure ownership path, then
    /// require the original setup. A committed local identity must pass the
    /// same current-device proof as normal unlock; its old workflow status
    /// never overrides retirement. No root is reopened for identity handoff.
    pub fn complete_protected_user_setup_unlock(
        &mut self,
        attempt: UserSetupUnlockAttempt,
        key: ProtectedStoreKey,
        entropy: &mut impl EntropySource,
    ) -> Result<UserSetupStatus, HostError> {
        self.check_attempt_marker(&attempt.marker)?;
        self.attempt = None;
        if key.store_id() != attempt.store {
            return Err(HostError::KeyHost(KeyHostError::WrongStore));
        }
        self.complete_open_with(key.into_key(), entropy, |session| {
            let status = session
                .user_setup_status()?
                .ok_or(IntentError::InvalidUserSetup)?;
            let device = match status.identity {
                Some(identity) => Some(Self::restore_local_device(session, identity.subject)?.1),
                None => {
                    session.resumable_user_setup()?;
                    None
                }
            };
            Ok((status, device))
        })
    }
}

/// Explicitly continue a recorded pre-enrollment zero-mnemonic pairing session
/// across a lock/restart boundary. Grants no member Caller before completion.
///
/// ```compile_fail
/// use resource_service::EnrolleePairingUnlockAttempt;
/// fn copy(attempt: &EnrolleePairingUnlockAttempt) -> EnrolleePairingUnlockAttempt {
///     attempt.clone()
/// }
/// ```
#[must_use = "return the attempt with the platform result, or cancel it"]
pub struct EnrolleePairingUnlockAttempt {
    store: LocalStoreId,
    marker: Arc<()>,
}

impl EnrolleePairingUnlockAttempt {
    pub fn store_id(&self) -> LocalStoreId {
        self.store
    }
}

impl<R: Repository> ResourceHost<R> {
    pub fn begin_enrollee_pairing_unlock(
        &mut self,
    ) -> Result<EnrolleePairingUnlockAttempt, HostError> {
        match self.lock_state() {
            HostLockState::Unlocked => return Err(HostError::AlreadyUnlocked),
            HostLockState::LockedPendingCleanup => return Err(HostError::CleanupRequired),
            HostLockState::Locked => {}
        }
        let marker = Arc::new(());
        self.attempt = Some(Arc::clone(&marker));
        Ok(EnrolleePairingUnlockAttempt {
            store: self.store_id(),
            marker,
        })
    }

    pub fn cancel_enrollee_pairing_unlock(
        &mut self,
        attempt: &EnrolleePairingUnlockAttempt,
    ) -> Result<(), HostError> {
        self.check_attempt_marker(&attempt.marker)?;
        self.attempt = None;
        Ok(())
    }

    pub fn complete_protected_enrollee_pairing_unlock(
        &mut self,
        attempt: EnrolleePairingUnlockAttempt,
        key: ProtectedStoreKey,
        entropy: &mut impl EntropySource,
    ) -> Result<EnrolleePairingStatus, HostError> {
        self.check_attempt_marker(&attempt.marker)?;
        self.attempt = None;
        if key.store_id() != attempt.store {
            return Err(HostError::KeyHost(KeyHostError::WrongStore));
        }
        self.complete_open_with(key.into_key(), entropy, |session| {
            let status = session
                .enrollee_pairing_status()?
                .ok_or(IntentError::UnknownPairingCeremony)?;
            let device = match status.phase {
                EnrolleePairingPhase::Rejected => return Err(IntentError::PairingRejected),
                EnrolleePairingPhase::Enrolled => {
                    Some(Self::restore_local_device(session, status.local_subject)?.1)
                }
                EnrolleePairingPhase::Initialized | EnrolleePairingPhase::ApproverVerified => None,
            };
            Ok((status, device))
        })
    }
}
