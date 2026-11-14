use std::fmt;
use std::sync::Arc;

use resource_core::repository::Repository;
use resource_core::{Caller, Subject};
use resource_crypto::{DeviceSigner, EntropySource, LocalStoreKey};
use resource_types::LocalStoreId;

use crate::store::ClosedStore;
use crate::{IntentError, ResourceSession};

/// Describes only the resources owned by this host. It does not certify
/// cancellation of external tasks, platform key protection or memory erasure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostLockState {
    Unlocked,
    /// Output is denied, but the original uncertain transition still needs
    /// its session and K_store. Retry finish_lock; never reopen this session.
    LockedPendingCleanup,
    /// The host owns neither an unlocked session nor K_store.
    Locked,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HostError {
    Locked,
    AlreadyUnlocked,
    NotLocked,
    CleanupRequired,
    StaleUnlock,
    Session(IntentError),
}

impl From<IntentError> for HostError {
    fn from(error: IntentError) -> Self {
        Self::Session(error)
    }
}

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HostError {}

/// One platform unlock request for an exact installation and subject. Not a
/// capability, persisted credential or proof of successful user verification.
/// The platform returns it with K_store; only the issuing live host can accept
/// it, once. A new attempt, cancellation or lock invalidates the old result.
///
/// ```compile_fail
/// use resource_service::UnlockAttempt;
/// fn forge() -> UnlockAttempt {
///     UnlockAttempt { store: todo!(), subject: todo!(), marker: todo!() }
/// }
/// ```
///
/// ```compile_fail
/// use resource_service::UnlockAttempt;
/// fn copy(attempt: &UnlockAttempt) -> UnlockAttempt { attempt.clone() }
/// ```
#[must_use = "return the attempt with the platform result, or cancel it"]
pub struct UnlockAttempt {
    store: LocalStoreId,
    subject: Subject,
    marker: Arc<()>,
}

impl UnlockAttempt {
    pub fn store_id(&self) -> LocalStoreId {
        self.store
    }

    pub fn subject(&self) -> Subject {
        self.subject
    }
}

enum HostStorage<R: Repository> {
    Live(Box<ResourceSession<R>>),
    Closed(ClosedStore<R>),
}

/// Single-writer lifecycle coordinator, not a platform KeyHost or permission
/// engine. Platform protection/unsealing and purpose-limited signers stay in
/// trusted adapters. Cancel/drop their tasks and externally held secrets too;
/// closing this host cannot revoke copies already returned to those owners.
pub struct ResourceHost<R: Repository> {
    // Taken only during synchronous ownership transfers and restored on every
    // returned error. No asynchronous platform call runs inside a transfer.
    storage: Option<HostStorage<R>>,
    attempt: Option<Arc<()>>,
}

impl<R: Repository> ResourceHost<R> {
    /// An existing encrypted installation, without reading or unsealing it.
    pub fn new(repository: R, store: LocalStoreId) -> Self {
        Self {
            storage: Some(HostStorage::Closed(ClosedStore::new(repository, store))),
            attempt: None,
        }
    }

    /// Adopt a session whose K_store was protected before repository creation.
    /// This does not itself provide that platform protection.
    pub fn from_session(session: ResourceSession<R>) -> Self {
        Self {
            storage: Some(HostStorage::Live(Box::new(session))),
            attempt: None,
        }
    }

    pub fn store_id(&self) -> LocalStoreId {
        match self.storage() {
            HostStorage::Live(session) => session.store_id(),
            HostStorage::Closed(store) => store.store_id(),
        }
    }

    pub fn lock_state(&self) -> HostLockState {
        match self.storage() {
            HostStorage::Live(session) if !session.is_locked() => HostLockState::Unlocked,
            HostStorage::Live(_) => HostLockState::LockedPendingCleanup,
            HostStorage::Closed(_) => HostLockState::Locked,
        }
    }

    pub fn session(&self) -> Result<&ResourceSession<R>, HostError> {
        match self.storage() {
            HostStorage::Live(session) if !session.is_locked() => Ok(session),
            _ => Err(HostError::Locked),
        }
    }

    pub fn session_mut(&mut self) -> Result<&mut ResourceSession<R>, HostError> {
        match self.storage.as_mut().expect("host ownership restored") {
            HostStorage::Live(session) if !session.is_locked() => Ok(session),
            _ => Err(HostError::Locked),
        }
    }

    /// Invalidate platform callbacks and deny new service before cleanup.
    /// A settled session closes without IO or entropy. An uncertain one stays
    /// logically locked until its original transaction can be recovered.
    pub fn lock(&mut self) -> Result<HostLockState, HostError> {
        self.attempt = None;
        if let Some(HostStorage::Live(session)) = &mut self.storage
            && !session.is_locked()
        {
            session.lock()?;
        }
        self.close_if_settled();
        Ok(self.lock_state())
    }

    /// Retry only the original recovery path, never a replacement journal or
    /// signature. Failure leaves output denied and reports retained secrets.
    pub fn finish_lock(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<HostLockState, HostError> {
        if let Some(HostStorage::Live(session)) = &mut self.storage {
            if !session.is_locked() {
                return Err(HostError::NotLocked);
            }
            if !session.can_close() {
                session.recover(entropy)?;
            }
        }
        self.close_if_settled();
        Ok(self.lock_state())
    }

    pub fn begin_unlock(&mut self, subject: Subject) -> Result<UnlockAttempt, HostError> {
        match self.lock_state() {
            HostLockState::Unlocked => return Err(HostError::AlreadyUnlocked),
            HostLockState::LockedPendingCleanup => return Err(HostError::CleanupRequired),
            HostLockState::Locked => {}
        }
        let marker = Arc::new(());
        self.attempt = Some(marker.clone());
        Ok(UnlockAttempt {
            store: self.store_id(),
            subject,
            marker,
        })
    }

    pub fn cancel_unlock(&mut self, attempt: &UnlockAttempt) -> Result<(), HostError> {
        self.check_attempt(attempt)?;
        self.attempt = None;
        Ok(())
    }

    /// Call only from the trusted platform completion, after actual key
    /// protection/user verification. A stale result is dropped before entropy,
    /// signing or repository IO. Every accepted attempt is consumed even when
    /// replay, entropy, key authentication or subject authentication fails.
    pub fn complete_unlock(
        &mut self,
        attempt: UnlockAttempt,
        key: LocalStoreKey,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<Caller, HostError> {
        self.check_attempt(&attempt)?;
        self.attempt = None;
        let HostStorage::Closed(store) = self.storage.take().expect("host ownership restored")
        else {
            unreachable!("an unlock attempt exists only for a closed store")
        };
        match ResourceSession::reopen(store, key, entropy) {
            Ok(session) => {
                let result = session
                    .kernel()
                    .and_then(|kernel| Ok(kernel.authenticate(attempt.subject, signer)?));
                match result {
                    Ok(caller) => {
                        self.storage = Some(HostStorage::Live(Box::new(session)));
                        Ok(caller)
                    }
                    Err(error) => {
                        self.storage = Some(HostStorage::Closed(session.into_closed()));
                        Err(error.into())
                    }
                }
            }
            Err(failure) => {
                let (store, error) = *failure;
                self.storage = Some(HostStorage::Closed(store));
                Err(error.into())
            }
        }
    }

    fn check_attempt(&self, attempt: &UnlockAttempt) -> Result<(), HostError> {
        if self
            .attempt
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &attempt.marker))
        {
            Ok(())
        } else {
            Err(HostError::StaleUnlock)
        }
    }

    fn storage(&self) -> &HostStorage<R> {
        self.storage.as_ref().expect("host ownership restored")
    }

    fn close_if_settled(&mut self) {
        if let Some(HostStorage::Live(session)) = &self.storage
            && session.is_locked()
            && session.can_close()
        {
            let Some(HostStorage::Live(session)) = self.storage.take() else {
                unreachable!("checked live session")
            };
            self.storage = Some(HostStorage::Closed(session.into_closed()));
        }
    }
}
