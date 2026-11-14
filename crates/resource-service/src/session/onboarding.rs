use std::sync::Arc;

use resource_core::RuleError;
use resource_core::repository::Repository;
use resource_crypto::EntropySource;

use super::ResourceSession;
use crate::journal::{SessionCheckpoint, SessionEvent};
use crate::onboarding::UserSetupEvent;
use crate::{
    IntentError, RecoveryMaterial, RecoveryMaterialError, RecoveryMaterialRequest,
    RecoverySetupRequest, UserSetupStatus,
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
        Ok(self.user_setup.status.expect("applied setup request"))
    }

    pub fn user_setup_status(&self) -> Result<Option<UserSetupStatus>, IntentError> {
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        self.check_ready()?;
        Ok(self.user_setup.status)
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
