use std::fmt;
use std::sync::Arc;

use protocol_crypto::{DeviceSigner, DeviceSigningKey, EntropySource, LocalStoreKey};
use protocol_types::LocalStoreId;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, DeviceRef, LocalWorkHandle, RuleError, Subject};

use crate::store::ClosedStore;
use crate::{IntentError, KeyHostError, ProtectedStoreKey, ResourceSession};

mod onboarding;
pub use onboarding::{EnrolleePairingUnlockAttempt, UserSetupUnlockAttempt};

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
    NoLocalDeviceKey,
    KeyHost(KeyHostError),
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
/// use peer_workflows::UnlockAttempt;
/// fn forge() -> UnlockAttempt {
///     UnlockAttempt { store: todo!(), subject: todo!(), marker: todo!() }
/// }
/// ```
///
/// ```compile_fail
/// use peer_workflows::UnlockAttempt;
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

struct HostDevice {
    reference: DeviceRef,
    signing: DeviceSigningKey,
}

/// Single-writer lifecycle coordinator, not a platform KeyHost or permission
/// engine. Platform protection/unsealing and purpose-limited signers stay in
/// trusted adapters; installation-encrypted software keys can be restored here.
/// Cancel/drop external tasks and secrets too; closing this host cannot revoke
/// copies already returned to those owners.
pub struct ResourceHost<R: Repository> {
    store_id: LocalStoreId,
    // Taken only during synchronous ownership transfers and restored on every
    // returned error. No asynchronous platform call runs inside a transfer.
    storage: Option<HostStorage<R>>,
    attempt: Option<Arc<()>>,
    local_device: Option<Box<HostDevice>>,
}

impl<R: Repository> ResourceHost<R> {
    /// An existing encrypted installation, without reading or unsealing it.
    pub fn new(repository: R, store: LocalStoreId) -> Self {
        Self {
            store_id: store,
            storage: Some(HostStorage::Closed(ClosedStore::new(repository, store))),
            attempt: None,
            local_device: None,
        }
    }

    /// Adopt a session whose K_store was protected before repository creation.
    /// This does not itself provide that platform protection.
    pub fn from_session(session: ResourceSession<R>) -> Self {
        Self {
            store_id: session.store_id(),
            storage: Some(HostStorage::Live(Box::new(session))),
            attempt: None,
            local_device: None,
        }
    }

    pub fn store_id(&self) -> LocalStoreId {
        self.store_id
    }

    pub fn lock_state(&self) -> HostLockState {
        match self.storage.as_ref() {
            Some(HostStorage::Live(session)) if !session.is_locked() => HostLockState::Unlocked,
            Some(HostStorage::Live(_)) => HostLockState::LockedPendingCleanup,
            Some(HostStorage::Closed(_)) | None => HostLockState::Locked,
        }
    }

    pub fn session(&self) -> Result<&ResourceSession<R>, HostError> {
        match self.storage.as_ref() {
            Some(HostStorage::Live(session)) if !session.is_locked() => Ok(session),
            _ => Err(HostError::Locked),
        }
    }

    pub fn session_mut(&mut self) -> Result<&mut ResourceSession<R>, HostError> {
        match self.storage.as_mut() {
            Some(HostStorage::Live(session)) if !session.is_locked() => Ok(session),
            _ => Err(HostError::Locked),
        }
    }

    /// Invalidate platform callbacks and deny new service before cleanup.
    /// A settled session closes without IO or entropy. An uncertain one stays
    /// logically locked until its original transaction can be recovered.
    pub fn lock(&mut self) -> Result<HostLockState, HostError> {
        self.attempt = None;
        self.local_device = None;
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
            self.local_device = None;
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

    /// Call only from trusted platform completion, after key unsealing under
    /// the approved platform policy. A stale result is dropped before entropy,
    /// signing or repository IO. Every accepted attempt is consumed even when
    /// replay, entropy, key authentication or subject authentication fails.
    pub fn complete_unlock(
        &mut self,
        attempt: UnlockAttempt,
        key: LocalStoreKey,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<Caller, HostError> {
        self.complete_unlock_with(attempt, key, entropy, |session, subject| {
            let caller = session.kernel()?.authenticate(subject, signer)?;
            Ok((caller, None))
        })
    }

    /// Restore this installation's encrypted software signer. No fixture or
    /// external copy of its private seed is needed; K_store must still come
    /// from an actually verified platform unlock. Same attempt/replay path as
    /// platform signers, and the host owns/drops this key at the lock boundary.
    pub fn complete_local_unlock(
        &mut self,
        attempt: UnlockAttempt,
        key: LocalStoreKey,
        entropy: &mut impl EntropySource,
    ) -> Result<Caller, HostError> {
        self.complete_unlock_with(attempt, key, entropy, |session, subject| {
            let (caller, device) = Self::restore_local_device(session, subject)?;
            Ok((caller, Some(device)))
        })
    }

    fn restore_local_device(
        session: &ResourceSession<R>,
        subject: Subject,
    ) -> Result<(Caller, HostDevice), IntentError> {
        let signing = session.local_device_key(subject)?;
        let kernel = session.kernel()?;
        let caller = kernel.authenticate(subject, &signing)?;
        let reference = kernel
            .identity(subject.user)?
            .current_device(subject.device)?
            .reference();
        Ok((caller, HostDevice { reference, signing }))
    }

    pub(crate) fn adopt_local_device(&mut self, subject: Subject) -> Result<Caller, HostError> {
        let session = self.session()?;
        let (caller, device) = Self::restore_local_device(session, subject)?;
        self.local_device = Some(Box::new(device));
        Ok(caller)
    }

    /// Accept an installation-bound platform result through the same one-shot
    /// replay and authentication path. Unsealing is not current membership or
    /// evidence that the OS performed fresh user verification.
    pub fn complete_protected_unlock(
        &mut self,
        attempt: UnlockAttempt,
        key: ProtectedStoreKey,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<Caller, HostError> {
        let key = self.check_protected_key(&attempt, key)?;
        self.complete_unlock(attempt, key, signer, entropy)
    }

    /// Restore an installation-encrypted software signer instead of borrowing
    /// a separately protected platform signer. K_store protection is independent.
    pub fn complete_protected_local_unlock(
        &mut self,
        attempt: UnlockAttempt,
        key: ProtectedStoreKey,
        entropy: &mut impl EntropySource,
    ) -> Result<Caller, HostError> {
        let key = self.check_protected_key(&attempt, key)?;
        self.complete_local_unlock(attempt, key, entropy)
    }

    /// The same platform binding, but only for the historical author's private
    /// work. This does not turn a retired device into a current shared Caller.
    pub fn complete_protected_local_work_unlock(
        &mut self,
        attempt: UnlockAttempt,
        key: ProtectedStoreKey,
        reference: DeviceRef,
        entropy: &mut impl EntropySource,
    ) -> Result<LocalWorkHandle, HostError> {
        let key = self.check_protected_key(&attempt, key)?;
        self.complete_local_work_unlock(attempt, key, reference, entropy)
    }

    /// Recover only this historical author's own private work, including after
    /// retirement. The normal current-device unlock remains closed. Both use
    /// the same attempt, storage replay and fresh signer proof; the returned
    /// LocalWorkHandle cannot be passed to shared-resource service methods.
    pub fn complete_local_work_unlock(
        &mut self,
        attempt: UnlockAttempt,
        key: LocalStoreKey,
        reference: DeviceRef,
        entropy: &mut impl EntropySource,
    ) -> Result<LocalWorkHandle, HostError> {
        self.complete_unlock_with(attempt, key, entropy, |session, subject| {
            if subject != reference.subject {
                return Err(RuleError::WrongSubject.into());
            }
            let signing = session.local_work_device_key(reference)?;
            let work = session
                .kernel()?
                .authenticate_local_work(reference, &signing)?;
            Ok((work, Some(HostDevice { reference, signing })))
        })
    }

    /// No shared Caller or raw signing key escapes this private-work entry.
    pub fn with_local_work<T>(
        &mut self,
        work: impl FnOnce(&mut ResourceSession<R>, &LocalWorkHandle) -> Result<T, IntentError>,
    ) -> Result<T, HostError> {
        let Some(HostStorage::Live(session)) = &mut self.storage else {
            return Err(HostError::Locked);
        };
        if session.is_locked() {
            return Err(HostError::Locked);
        }
        let device = self
            .local_device
            .as_ref()
            .ok_or(HostError::NoLocalDeviceKey)?;
        let handle = session
            .kernel()?
            .authenticate_local_work(device.reference, &device.signing)
            .map_err(IntentError::from)?;
        Ok(work(session, &handle)?)
    }

    /// Trusted assembly only. The scoped borrow cannot export an owned key or
    /// outlive a lock; every use first rechecks current device qualification.
    ///
    /// ```compile_fail
    /// use replica_kernel::repository::Repository;
    /// use peer_workflows::ResourceHost;
    /// fn escape<R: Repository>(host: &mut ResourceHost<R>) {
    ///     let key = host.with_local_device(|_, _, key| Ok(key)).unwrap();
    ///     host.lock().unwrap();
    ///     drop(key);
    /// }
    /// ```
    pub fn with_local_device<T>(
        &mut self,
        work: impl FnOnce(&mut ResourceSession<R>, &Caller, &DeviceSigningKey) -> Result<T, IntentError>,
    ) -> Result<T, HostError> {
        let Some(HostStorage::Live(session)) = &mut self.storage else {
            return Err(HostError::Locked);
        };
        if session.is_locked() {
            return Err(HostError::Locked);
        }
        let device = self
            .local_device
            .as_ref()
            .ok_or(HostError::NoLocalDeviceKey)?;
        let caller = session
            .kernel()?
            .authenticate(device.reference.subject, &device.signing)
            .map_err(IntentError::from)?;
        Ok(work(session, &caller, &device.signing)?)
    }

    /// Read-only scoped access to the live session and local device signing key
    /// (for signing transport handshakes without mutating session or clearing caller state).
    pub fn with_local_device_ref<T>(
        &self,
        work: impl FnOnce(&ResourceSession<R>, &Caller, &DeviceSigningKey) -> Result<T, IntentError>,
    ) -> Result<T, HostError> {
        let Some(HostStorage::Live(session)) = &self.storage else {
            return Err(HostError::Locked);
        };
        if session.is_locked() {
            return Err(HostError::Locked);
        }
        let device = self
            .local_device
            .as_ref()
            .ok_or(HostError::NoLocalDeviceKey)?;
        let caller = session
            .kernel()?
            .authenticate(device.reference.subject, &device.signing)
            .map_err(IntentError::from)?;
        Ok(work(session, &caller, &device.signing)?)
    }

    fn complete_unlock_with<T>(
        &mut self,
        attempt: UnlockAttempt,
        key: LocalStoreKey,
        entropy: &mut impl EntropySource,
        authenticate: impl FnOnce(
            &ResourceSession<R>,
            Subject,
        ) -> Result<(T, Option<HostDevice>), IntentError>,
    ) -> Result<T, HostError> {
        self.check_attempt(&attempt)?;
        self.attempt = None;
        self.complete_open_with(key, entropy, |session| {
            authenticate(session, attempt.subject)
        })
    }

    fn complete_open_with<T>(
        &mut self,
        key: LocalStoreKey,
        entropy: &mut impl EntropySource,
        authenticate: impl FnOnce(&ResourceSession<R>) -> Result<(T, Option<HostDevice>), IntentError>,
    ) -> Result<T, HostError> {
        let Some(HostStorage::Closed(store)) = self.storage.take() else {
            return Err(HostError::AlreadyUnlocked);
        };
        match ResourceSession::reopen(store, key, entropy) {
            Ok(session) => {
                let result = authenticate(&session);
                match result {
                    Ok((result, device)) => {
                        self.local_device = device.map(Box::new);
                        self.storage = Some(HostStorage::Live(Box::new(session)));
                        Ok(result)
                    }
                    Err(error) => {
                        self.storage = Some(HostStorage::Closed(
                            session.into_closed_after_failed_unlock(),
                        ));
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

    fn check_protected_key(
        &mut self,
        attempt: &UnlockAttempt,
        key: ProtectedStoreKey,
    ) -> Result<LocalStoreKey, HostError> {
        self.check_attempt(attempt)?;
        if key.store_id() != attempt.store_id() {
            self.attempt = None;
            return Err(HostError::KeyHost(KeyHostError::WrongStore));
        }
        Ok(key.into_key())
    }

    fn check_attempt(&self, attempt: &UnlockAttempt) -> Result<(), HostError> {
        self.check_attempt_marker(&attempt.marker)
    }

    fn check_attempt_marker(&self, marker: &Arc<()>) -> Result<(), HostError> {
        if self
            .attempt
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, marker))
        {
            Ok(())
        } else {
            Err(HostError::StaleUnlock)
        }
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
