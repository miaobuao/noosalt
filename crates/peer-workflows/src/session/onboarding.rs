use std::sync::Arc;

use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, EntropySource, HpkeReceivingKey, ManagementSigningKey,
    RecoveryMaterialCheck,
};
use protocol_types::EndpointId;
use protocol_types::control::ControlScope;
use replica_kernel::identity::{DeviceRegistration, UserGenesis};
use replica_kernel::repository::Repository;
use replica_kernel::{Appointment, RuleError, Subject};

use super::ResourceSession;
use crate::journal::{SessionCheckpoint, SessionEvent};
use crate::onboarding::UserSetupEvent;
use crate::{
    IntentError, LocalUserKeys, RecoveryMaterial, RecoveryMaterialError, RecoveryMaterialRequest,
    RecoverySetupRequest, UserSetupIdentity, UserSetupStatus,
};

impl<R: Repository> ResourceSession<R> {
    /// Persist the exact trusted approval before issuing any root-material IO.
    /// A retry cannot silently switch operation, profile or approved target.
    /// No root, user identity or software device keys are created here.
    pub fn begin_user_setup(
        &mut self,
        request: RecoverySetupRequest,
        entropy: &mut impl EntropySource,
    ) -> Result<UserSetupStatus, IntentError> {
        self.check_user_setup_pending()?;
        if let Some(status) = self.user_setup.status {
            return if status.request == request {
                Ok(status)
            } else {
                Err(IntentError::UserSetupConflict)
            };
        }
        if self.frontier.count != 0 {
            return Err(IntentError::InvalidUserSetup);
        }
        let event = UserSetupEvent::Requested(request);
        self.user_setup.apply(event, &self.kernel)?;
        self.persist_event(SessionEvent::UserSetup(event), Vec::new(), entropy)?;
        self.user_setup.status.ok_or(IntentError::InvalidUserSetup)
    }

    pub fn user_setup_status(&self) -> Result<Option<UserSetupStatus>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        Ok(self.user_setup.status)
    }

    /// Trusted product ceremony: verify the exact recorded artifact, generate
    /// independent software keys, sign one genesis and reuse the original
    /// three-key transaction. Root material is borrowed, never persisted here.
    /// Unpublished pre-transaction candidates may be discarded; once pending,
    /// the original session recovery owns the exact genesis and key effects.
    pub fn initialize_user_setup(
        &mut self,
        material: &RecoveryMaterial,
        endpoint: EndpointId,
        entropy: &mut impl EntropySource,
    ) -> Result<UserSetupIdentity, IntentError> {
        let status = self
            .user_setup_status()?
            .ok_or(IntentError::InvalidUserSetup)?;
        if status.material != Some(material.receipt()) {
            return Err(IntentError::UserSetupConflict);
        }
        if let Some(identity) = status.identity {
            let kernel = self.kernel()?;
            let device = kernel
                .identity(identity.subject.user)?
                .current_device(identity.subject.device)?;
            if device.registration().endpoint != endpoint {
                return Err(IntentError::UserSetupConflict);
            }
            let signing = self.local_device_key(identity.subject)?;
            kernel.authenticate(identity.subject, &signing)?;
            return Ok(identity);
        }
        self.check_user_setup_pending()?;
        let root = material.card().phrase();
        let check = RecoveryMaterialCheck::new(material.receipt().material, entropy)?;
        let verified = root
            .verify_recovery_material(&check)
            .map_err(|_| IntentError::InvalidRecoveryMaterial)?;
        let signing = DeviceSigningKey::generate(entropy)?;
        let subject = Subject {
            user: material.receipt().material.user,
            device: signing.device_id(),
        };
        let management = ManagementSigningKey::generate(ControlScope::User(subject.user), entropy)?;
        let receiving = HpkeReceivingKey::generate(entropy)?;
        let genesis = UserGenesis::sign(
            status.request.profile,
            DeviceRegistration::sign(subject.user, endpoint, receiving.public_key(), &signing)?,
            Appointment::new(0, subject, &management)?,
            material.receipt().material.public_key,
            root,
        )?;
        self.initialize_user_with_keys(
            &genesis,
            subject.user,
            status.request.profile,
            LocalUserKeys {
                signing: &signing,
                receiving: &receiving,
                management: &management,
            },
            &verified,
            entropy,
        )?;
        self.user_setup
            .status
            .and_then(|status| status.identity)
            .ok_or(IntentError::InvalidUserSetup)
    }

    /// A replacement task invalidates old callbacks without revoking physical
    /// effects already performed by them. The same persistent setup survives.
    pub fn begin_recovery_material_request(
        &mut self,
    ) -> Result<RecoveryMaterialRequest, IntentError> {
        let status = self.resumable_user_setup()?;
        let marker = Arc::new(());
        self.recovery_request = Some(Arc::clone(&marker));
        Ok(RecoveryMaterialRequest {
            store: self.store_id(),
            status,
            marker,
        })
    }

    pub fn cancel_recovery_material_request(
        &mut self,
        request: &RecoveryMaterialRequest,
    ) -> Result<(), IntentError> {
        self.check_recovery_request(request)?;
        self.recovery_request = None;
        Ok(())
    }

    /// Accept each live attempt once, including errors. The material receipt
    /// commits in the original session log before the root returns to trusted
    /// ceremony assembly; this is not material verification or setup completion.
    pub fn complete_recovery_material_request(
        &mut self,
        request: RecoveryMaterialRequest,
        result: Result<RecoveryMaterial, RecoveryMaterialError>,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryMaterial, IntentError> {
        self.check_recovery_request(&request)?;
        self.recovery_request = None;
        let status = self.resumable_user_setup()?;
        if status != request.status {
            return Err(IntentError::UserSetupConflict);
        }
        let material = result?;
        let receipt = material.receipt();
        if receipt.request != status.request
            || receipt.material.profile != status.request.profile
            || status.material.is_some_and(|expected| expected != receipt)
        {
            return Err(IntentError::UserSetupConflict);
        }
        if status.material.is_none() {
            let event = UserSetupEvent::MaterialRecorded(receipt);
            self.user_setup.apply(event, &self.kernel)?;
            self.persist_event(SessionEvent::UserSetup(event), Vec::new(), entropy)?;
        }
        Ok(material)
    }

    pub(crate) fn resumable_user_setup(&self) -> Result<UserSetupStatus, IntentError> {
        self.check_user_setup_pending()?;
        self.user_setup.status.ok_or(IntentError::InvalidUserSetup)
    }

    fn check_user_setup_pending(&self) -> Result<(), IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        if self.frontier.checkpoint != SessionCheckpoint::default() {
            return Err(IntentError::InvalidUserSetup);
        }
        Ok(())
    }

    fn check_recovery_request(&self, request: &RecoveryMaterialRequest) -> Result<(), IntentError> {
        if self
            .recovery_request
            .as_ref()
            .is_some_and(|marker| Arc::ptr_eq(marker, &request.marker))
        {
            Ok(())
        } else {
            Err(IntentError::StaleRecoveryRequest)
        }
    }
}
