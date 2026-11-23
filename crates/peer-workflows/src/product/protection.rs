use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::recovery::EncryptedRecoveryBundleV1;
use protocol_types::{
    AccessDomainId, BackupId, FileVersionId, ObjectId, RecoveryTargetId, ResourceRef,
};
use replica_kernel::FileReadRequest;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use super::{Host, ProductError};
use crate::{
    FileBodyCheck, FileProtectionStatus, LocalCustodySpec, LocalCustodyStatus, PendingCustodyTask,
    RecoveryTargetSpec, RecoveryTargetStatus,
};

impl<R: InstallationRepository, O: ObjectRepository> Host<R, O> {
    pub fn approve_recovery_target(
        &mut self,
        id: RecoveryTargetId,
        spec: RecoveryTargetSpec,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryTargetStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.approve_recovery_target(caller, id, spec, entropy)?)
        })
    }

    pub fn revoke_recovery_target(
        &mut self,
        id: RecoveryTargetId,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryTargetStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.revoke_recovery_target(caller, id, entropy)?)
        })
    }

    pub fn recovery_targets(&mut self) -> Result<Vec<RecoveryTargetStatus>, ProductError> {
        self.with_session_and_objects(|session, _, caller| Ok(session.recovery_targets(caller)?))
    }

    pub fn load_domain_index_key(
        &mut self,
        domain: AccessDomainId,
    ) -> Result<DomainIndexKey, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let handle = session.kernel()?.open_domain_index_handle(caller, domain)?;
            Ok(session.load_domain_index_key(caller, &handle)?)
        })
    }

    pub fn begin_file_protection_check<'a>(
        &mut self,
        target: ResourceRef,
        version: FileVersionId,
        index: &'a DomainIndexKey,
    ) -> Result<FileBodyCheck<'a>, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            Ok(session.open_file_body_check(
                objects,
                caller,
                FileReadRequest {
                    target,
                    version: version.fact_id(),
                    proofs: &proofs,
                },
                index,
            )?)
        })
    }

    pub fn step_file_body_check(
        &mut self,
        check: &mut FileBodyCheck<'_>,
    ) -> Result<Option<ObjectId>, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            Ok(session.check_file_body(objects, caller, check)?)
        })
    }

    pub fn cancel_file_protection_check(
        &mut self,
        check: FileBodyCheck<'_>,
    ) -> Result<(), ProductError> {
        self.with_session_and_objects(|session, _, _| Ok(session.cancel_file_body_check(check)?))
    }

    pub fn finish_file_protection(
        &mut self,
        backup: BackupId,
        check: FileBodyCheck<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileProtectionStatus, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            let closure = session.finish_file_recovery_closure_check(objects, caller, check)?;
            Ok(session.prepare_file_protection(caller, backup, &closure, entropy)?)
        })
    }

    pub fn protect_file_version(
        &mut self,
        target: ResourceRef,
        version: FileVersionId,
        backup: BackupId,
        entropy: &mut impl EntropySource,
    ) -> Result<FileProtectionStatus, ProductError> {
        let index = self.load_domain_index_key(target.domain)?;
        let mut check = self.begin_file_protection_check(target, version, &index)?;
        loop {
            match self.step_file_body_check(&mut check) {
                Ok(Some(_)) => {}
                Ok(None) => break,
                Err(error) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "rollback cleanup while returning the primary body-check error"
                    )]
                    let _ = self.cancel_file_protection_check(check);
                    return Err(error);
                }
            }
        }
        self.finish_file_protection(backup, check, entropy)
    }

    pub fn file_protection_status(
        &mut self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileProtectionStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.file_protection_status(caller, target, version)?)
        })
    }

    pub fn pending_custody_tasks(&mut self) -> Result<Vec<PendingCustodyTask>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.pending_custody_tasks(caller)?)
        })
    }

    pub fn read_protection_bundle(
        &mut self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<EncryptedRecoveryBundleV1, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.read_file_protection_bundle(caller, target, version)?)
        })
    }

    pub fn approve_local_custody(
        &mut self,
        destination: RecoveryTargetId,
        spec: LocalCustodySpec,
        entropy: &mut impl EntropySource,
    ) -> Result<LocalCustodyStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.approve_local_custody(caller, destination, spec, entropy)?)
        })
    }

    pub fn revoke_local_custody(
        &mut self,
        destination: RecoveryTargetId,
        entropy: &mut impl EntropySource,
    ) -> Result<LocalCustodyStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.revoke_local_custody(caller, destination, entropy)?)
        })
    }

    pub fn local_custody_destinations(&mut self) -> Result<Vec<LocalCustodyStatus>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            Ok(session.local_custody_destinations(caller)?)
        })
    }
}
