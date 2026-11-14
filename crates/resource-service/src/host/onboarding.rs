use super::*;
use crate::UserSetupStatus;

/// Explicitly continue an already recorded initial recovery ceremony. This
/// request grants no member Caller and cannot reopen an initialized identity.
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
    /// require the original pre-identity setup. This returns workflow data,
    /// never an authenticated device, recovery root or membership capability.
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
            Ok((session.resumable_user_setup()?, None))
        })
    }
}
