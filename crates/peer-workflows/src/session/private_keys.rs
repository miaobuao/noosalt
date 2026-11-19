use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, EntropySource, HpkeReceivingKey, ManagementSigner,
    ManagementSigningKey, ProtectablePrivateKey, RecoveryMaterialBinding, VerifiedRecoveryMaterial,
};
use protocol_types::local::LocalPrivateKeyId;
use protocol_types::{IdentityProfileId, UserId};
use replica_kernel::identity::{UserGenesis, UserRecovery};
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, ControlTransition, DeviceRef, RuleError, Subject};

use super::ResourceSession;
use crate::journal::SessionEvent;
use crate::{IntentError, PrivateKeyBinding, PrivateKeyStatus};

impl<R: Repository> ResourceSession<R> {
    pub(crate) fn recover_user_with_keys(
        &mut self,
        recovery: &UserRecovery,
        keys: LocalUserKeys<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<Subject, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let (kernel, store) = self.parts()?;
        let subject = Subject {
            user: recovery.user,
            device: keys.signing.device_id(),
        };
        let registration = recovery
            .changes
            .enroll
            .iter()
            .find(|entry| entry.subject == subject)
            .ok_or(IntentError::InvalidPrivateKey)?;
        let manager = recovery
            .changes
            .next_manager
            .as_ref()
            .ok_or(IntentError::InvalidPrivateKey)?;
        if registration.receiving_public_key != keys.receiving.public_key()
            || manager.host != subject
            || manager.scope != keys.management.scope()
            || manager.public_key != keys.management.public_key()
            || kernel.identity(subject.user)?.has_control(recovery.id())
        {
            return Err(IntentError::InvalidPrivateKey);
        }
        let binding = |key| PrivateKeyBinding { subject, key };
        let signing = binding(keys.signing.local_key_id());
        let receiving = binding(keys.receiving.local_key_id());
        let management = binding(keys.management.local_key_id());
        let writes = vec![
            store.prepare_private_key(signing.record_key(store)?, keys.signing, entropy)?,
            store.prepare_private_key(receiving.record_key(store)?, keys.receiving, entropy)?,
            store.prepare_private_key(management.record_key(store)?, keys.management, entropy)?,
        ];
        let transition = ControlTransition::RecoverUser(Box::new(recovery.clone()));
        self.kernel.apply_control(&transition)?;
        self.persist_event(SessionEvent::Control(transition), writes, entropy)?;
        self.protection_changes.changed(recovery.user);
        Ok(subject)
    }

    /// Persist generated local keys and the approved genesis in one original
    /// session transaction after a matching material round trip. That proof is
    /// not independent custody or backup. Remote observation never invents keys.
    pub fn initialize_user_with_keys(
        &mut self,
        genesis: &UserGenesis,
        expected_user: UserId,
        expected_profile: IdentityProfileId,
        keys: LocalUserKeys<'_>,
        recovery: &VerifiedRecoveryMaterial,
        entropy: &mut impl EntropySource,
    ) -> Result<[PrivateKeyStatus; 3], IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        if recovery.binding()
            != (RecoveryMaterialBinding {
                user: genesis.user,
                profile: genesis.profile,
                public_key: genesis.recovery_public_key,
            })
        {
            return Err(IntentError::InvalidRecoveryMaterial);
        }
        if self.user_setup.status.is_some_and(|status| {
            status.material.map(|receipt| receipt.material) != Some(recovery.binding())
        }) {
            return Err(IntentError::InvalidRecoveryMaterial);
        }
        let (kernel, store) = self.parts()?;
        let subject = genesis.device.subject;
        if subject.device != keys.signing.device_id()
            || genesis.device.receiving_public_key != keys.receiving.public_key()
            || genesis.manager.host != subject
            || genesis.manager.scope != keys.management.scope()
            || genesis.manager.public_key != keys.management.public_key()
            || genesis.user != expected_user
            || genesis.profile != expected_profile
        {
            return Err(IntentError::InvalidPrivateKey);
        }
        let binding = |key| PrivateKeyBinding { subject, key };
        let signing = binding(keys.signing.local_key_id());
        let receiving = binding(keys.receiving.local_key_id());
        let management = binding(keys.management.local_key_id());
        let status = [signing.status(), receiving.status(), management.status()];
        if let Ok(identity) = kernel.identity(genesis.user) {
            if !identity.has_control(genesis.id()) {
                return Err(RuleError::InvalidChange.into());
            }
            kernel.authenticate(subject, keys.signing)?;
            signing
                .load::<DeviceSigningKey>(store)?
                .ok_or(IntentError::UnknownPrivateKey)?;
            receiving
                .load::<HpkeReceivingKey>(store)?
                .ok_or(IntentError::UnknownPrivateKey)?;
            management
                .load::<ManagementSigningKey>(store)?
                .ok_or(IntentError::UnknownPrivateKey)?;
            return Ok(status);
        }
        let writes = vec![
            store.prepare_private_key(signing.record_key(store)?, keys.signing, entropy)?,
            store.prepare_private_key(receiving.record_key(store)?, keys.receiving, entropy)?,
            store.prepare_private_key(management.record_key(store)?, keys.management, entropy)?,
        ];
        let transition = ControlTransition::InitializeUser {
            genesis: Box::new(genesis.clone()),
            expected_user,
            expected_profile,
        };
        self.kernel.apply_control(&transition)?;
        self.persist_event(SessionEvent::Control(transition), writes, entropy)?;
        Ok(status)
    }

    /// Prepare material, including a future management key before its signed
    /// appointment. The record grants no signing/receiving qualification.
    pub fn cache_local_private_key<K: ProtectablePrivateKey>(
        &mut self,
        caller: &Caller,
        key: &K,
        entropy: &mut impl EntropySource,
    ) -> Result<PrivateKeyStatus, IntentError> {
        let (kernel, store) = self.parts()?;
        let subject = kernel.caller_subject(caller)?;
        let binding = PrivateKeyBinding {
            subject,
            key: key.local_key_id(),
        };
        kernel.check_private_key_observation(subject, binding.key)?;
        if binding.load::<K>(store)?.is_some() {
            return Ok(binding.status());
        }
        let write = store.prepare_private_key(binding.record_key(store)?, key, entropy)?;
        self.persist_event(SessionEvent::CachePrivateKey(binding), vec![write], entropy)?;
        Ok(binding.status())
    }

    pub(crate) fn local_device_key(
        &self,
        subject: Subject,
    ) -> Result<DeviceSigningKey, IntentError> {
        let (kernel, _) = self.parts()?;
        kernel.check_private_key_observation(
            subject,
            LocalPrivateKeyId::DeviceSigning(subject.device),
        )?;
        self.load_device_key(subject)
    }

    pub(crate) fn local_work_device_key(
        &self,
        reference: DeviceRef,
    ) -> Result<DeviceSigningKey, IntentError> {
        let (kernel, _) = self.parts()?;
        kernel
            .identity(reference.subject.user)?
            .historical_device(reference)?;
        self.load_device_key(reference.subject)
    }

    fn load_device_key(&self, subject: Subject) -> Result<DeviceSigningKey, IntentError> {
        let (_, store) = self.parts()?;
        PrivateKeyBinding {
            subject,
            key: LocalPrivateKeyId::DeviceSigning(subject.device),
        }
        .load(store)?
        .ok_or(IntentError::UnknownPrivateKey)
    }

    pub(crate) fn local_receiving_key(
        &self,
        caller: &Caller,
    ) -> Result<HpkeReceivingKey, IntentError> {
        self.local_receiving_key_with_guard(caller, &mut |_| Ok(()))
    }

    pub(super) fn local_receiving_key_with_guard(
        &self,
        caller: &Caller,
        guard: &mut impl FnMut(&replica_kernel::Kernel) -> Result<(), IntentError>,
    ) -> Result<HpkeReceivingKey, IntentError> {
        let (kernel, store) = self.parts()?;
        guard(kernel)?;
        let subject = kernel.caller_subject(caller)?;
        let public = kernel
            .identity(subject.user)?
            .current_device(subject.device)?
            .registration()
            .receiving_public_key;
        PrivateKeyBinding {
            subject,
            key: LocalPrivateKeyId::Receiving(public),
        }
        .load_with_guard(store, &mut || guard(kernel))?
        .ok_or(IntentError::UnknownPrivateKey)
    }
}

/// Generated keys stay borrowed until the original transaction is acknowledged.
/// This does not persist recovery-root or transport secrets.
pub struct LocalUserKeys<'a> {
    pub signing: &'a DeviceSigningKey,
    pub receiving: &'a HpkeReceivingKey,
    pub management: &'a ManagementSigningKey,
}
