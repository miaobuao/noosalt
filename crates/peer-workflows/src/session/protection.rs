use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::local::RecordRevision;
use protocol_types::recovery::{EncryptedRecoveryBundleV1, SignedCustodyReceiptV1};
use protocol_types::{BackupId, FileVersionId, RecoveryTargetId, ResourceRef};
use replica_kernel::objects::FileBodyClosureValidation;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, FileReadRequest, RuleError};

use super::{IntentError, ResourceSession, SessionEvent};
use crate::ValidatedFileRecoveryClosure;
use crate::journal::SessionEntry;
use crate::protection::{
    BUNDLE_PURPOSE, CustodyReplicaCheck, CustodyReplicaCheckStep, CustodyReplicaPhase,
    CustodyTaskKey, FileProtectionBinding, FileProtectionEvent, FileProtectionPhase,
    FileProtectionStatus, PendingCustodyTask, ProtectionChanged, RecoveryTargetEvent,
    RecoveryTargetPhase, RecoveryTargetSpec, RecoveryTargetStatus, StoredRecoveryBundle,
};

impl<R: Repository> ResourceSession<R> {
    pub(super) fn confirm_replayed_recovery_bundle(
        &self,
        entry: &SessionEntry,
    ) -> Result<(), IntentError> {
        let SessionEvent::FileProtection(FileProtectionEvent::Prepare(binding)) = &entry.event
        else {
            return Ok(());
        };
        let key = StoredRecoveryBundle::key(&self.store, binding.requester.user, binding.backup)?;
        let (revision, fingerprint) = entry
            .effects
            .get(&key)
            .ok_or(IntentError::InvalidSessionState)?;
        if *revision != RecordRevision::FIRST {
            return Err(IntentError::InvalidSessionState);
        }
        self.store.verify_effect(key, *revision, *fingerprint)
    }

    /// Approve an encrypted-backup destination after rejecting same-device/disk
    /// paths, evictable browser origins, the caller's own device, and retired
    /// or unknown peer devices.
    pub fn approve_recovery_target(
        &mut self,
        caller: &Caller,
        id: RecoveryTargetId,
        spec: RecoveryTargetSpec,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryTargetStatus, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.caller_subject(caller)?;
        spec.validate_static(subject.user)?;
        if let protocol_types::recovery::CustodyActor::PeerDevice(peer) = spec.actor {
            if peer.device == subject.device {
                return Err(IntentError::InvalidRecoveryTarget);
            }
            self.kernel
                .identity(subject.user)?
                .current_device(peer.device)?;
        }
        if let Some(existing) = self
            .protection
            .target_status(&self.kernel, subject.user, id)
        {
            return if existing.spec == spec && existing.phase == RecoveryTargetPhase::Approved {
                Ok(existing)
            } else {
                Err(IntentError::RecoveryTargetConflict)
            };
        }
        let event = SessionEvent::RecoveryTarget(RecoveryTargetEvent::Approve {
            approver: subject,
            id,
            spec,
        });
        self.apply_and_persist(event, Vec::new(), entropy)?;
        self.protection
            .target_status(&self.kernel, subject.user, id)
            .ok_or(IntentError::InvalidSessionState)
    }

    /// Revoke an approved backup destination without deleting local originals
    /// or recovery bundles. Protected versions relying solely on this target
    /// immediately surface `FileProtectionPhase::NeedsAttention`.
    pub fn revoke_recovery_target(
        &mut self,
        caller: &Caller,
        id: RecoveryTargetId,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryTargetStatus, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.caller_subject(caller)?;
        let existing = self
            .protection
            .target_status(&self.kernel, subject.user, id)
            .ok_or(IntentError::UnknownRecoveryTarget)?;
        if existing.phase == RecoveryTargetPhase::Revoked {
            return Ok(existing);
        }
        let event = SessionEvent::RecoveryTarget(RecoveryTargetEvent::Revoke {
            revoker: subject,
            id,
        });
        self.apply_and_persist(event, Vec::new(), entropy)?;
        self.protection
            .target_status(&self.kernel, subject.user, id)
            .ok_or(IntentError::InvalidSessionState)
    }

    pub fn recovery_target_status(
        &self,
        caller: &Caller,
        id: RecoveryTargetId,
    ) -> Result<RecoveryTargetStatus, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        self.protection
            .target_status(kernel, subject.user, id)
            .ok_or(IntentError::UnknownRecoveryTarget)
    }

    pub fn recovery_targets(
        &self,
        caller: &Caller,
    ) -> Result<Vec<RecoveryTargetStatus>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        Ok(self.protection.target_statuses(kernel, subject.user))
    }

    /// Seal a verified file recovery closure to the caller's genesis
    /// `RecoveryPublicKey`, persist the exact `EncryptedRecoveryBundleV1` for
    /// idempotent retry without re-encrypting or requiring the root phrase, and
    /// establish a monotonic `ProtectionReason::RecoveryMaterial` root over its
    /// body closure.
    pub fn prepare_file_protection(
        &mut self,
        caller: &Caller,
        backup: BackupId,
        closure: &ValidatedFileRecoveryClosure,
        entropy: &mut impl EntropySource,
    ) -> Result<FileProtectionStatus, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.caller_subject(caller)?;
        if subject.user != closure.reader() {
            return Err(RuleError::WrongSubject.into());
        }
        let target = closure.content().target();
        let version = FileVersionId::from_fact_id(closure.content().version());
        let profile = closure.protocol_profile();
        let body_objects = closure.content().body().objects().clone();
        if let Some(existing) = self.protection.plan(subject.user, target, version) {
            if existing.binding.backup != backup
                || existing.binding.profile != profile
                || existing.binding.body_objects != body_objects
            {
                return Err(IntentError::FileProtectionConflict);
            }
            drop(StoredRecoveryBundle::load(&self.store, &existing.binding)?);
            return Ok(self
                .protection
                .file_status(&self.kernel, subject.user, target, version));
        }
        if self.protection.backup_used(subject.user, backup) {
            return Err(IntentError::FileProtectionConflict);
        }
        if !self
            .protection
            .has_active_target(&self.kernel, subject.user)
        {
            return Err(IntentError::NoApprovedRecoveryTarget);
        }
        let bundle = self.seal_file_recovery_bundle(caller, backup, closure, entropy)?;
        let bundle_object = bundle.id();
        let binding = FileProtectionBinding {
            requester: subject,
            target,
            version,
            profile,
            backup,
            bundle_object,
            body_objects,
        };
        self.protection.check_prepare(&binding, &self.kernel)?;
        let key = StoredRecoveryBundle::key(&self.store, subject.user, backup)?;
        let stored = StoredRecoveryBundle {
            owner: subject.user,
            target,
            version,
            backup,
            bundle,
        };
        let write = self
            .store
            .prepare_write(key, BUNDLE_PURPOSE, None, &stored, entropy)?;
        let event = SessionEvent::FileProtection(FileProtectionEvent::Prepare(Box::new(binding)));
        self.apply_and_persist(event, vec![write], entropy)?;
        Ok(self
            .protection
            .file_status(&self.kernel, subject.user, target, version))
    }

    /// Load the exact sealed `EncryptedRecoveryBundleV1` persisted for an
    /// active protection plan, verifying its committed journal effect.
    pub fn read_file_protection_bundle(
        &self,
        caller: &Caller,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<EncryptedRecoveryBundleV1, IntentError> {
        let (kernel, store) = self.parts()?;
        let subject = kernel.caller_subject(caller)?;
        let plan = self
            .protection
            .plan(subject.user, target, version)
            .ok_or(IntentError::UnknownFileProtection)?;
        StoredRecoveryBundle::load(store, &plan.binding)
    }

    pub fn file_protection_status(
        &self,
        caller: &Caller,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileProtectionStatus, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        Ok(self
            .protection
            .file_status(kernel, subject.user, target, version))
    }

    pub fn file_protections(
        &self,
        caller: &Caller,
    ) -> Result<Vec<FileProtectionStatus>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        Ok(self.protection.user_file_statuses(kernel, subject.user))
    }

    pub fn pending_file_protections(
        &self,
        caller: &Caller,
    ) -> Result<Vec<FileProtectionStatus>, IntentError> {
        Ok(self
            .file_protections(caller)?
            .into_iter()
            .filter(|status| {
                matches!(
                    status.phase,
                    FileProtectionPhase::Protecting | FileProtectionPhase::NeedsAttention
                )
            })
            .collect())
    }

    /// Register before inspecting pending protection/custody work to avoid a
    /// lost wake between the empty check and sleeping. Ready only asks the
    /// host to recheck through this service; uncertain writes, user device
    /// retirement, file admission, and session invalidation also wake it.
    pub fn protection_changed(&self, caller: &Caller) -> Result<ProtectionChanged, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        Ok(self.protection_changes.subscribe(subject.user))
    }

    /// Enumerate pending custody work across active approved targets and
    /// existing protection plans (`UploadAndVerify`, `Verify`, `RepairAndVerify`).
    pub fn pending_custody_tasks(
        &self,
        caller: &Caller,
    ) -> Result<Vec<PendingCustodyTask>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        Ok(self.protection.pending_tasks(kernel, subject.user))
    }

    /// Indexed lookup for whether `key` currently requires upload, verify, or
    /// repair against an active approved recovery target.
    pub fn custody_task_for(
        &self,
        caller: &Caller,
        key: CustodyTaskKey,
    ) -> Result<Option<PendingCustodyTask>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        Ok(self.protection.task_for(kernel, subject.user, key))
    }

    /// Indexed lookup for an explicit or periodic custody recheck, including
    /// already `ReplicaVerified` replicas on an active target.
    pub fn custody_recheck_task(
        &self,
        caller: &Caller,
        key: CustodyTaskKey,
    ) -> Result<Option<PendingCustodyTask>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        Ok(self.protection.recheck_task(kernel, subject.user, key))
    }

    /// Enumerate verified replicas currently relying on `destination` for
    /// periodic host-triggered health rechecks.
    pub fn custody_target_recheck_keys(
        &self,
        caller: &Caller,
        destination: RecoveryTargetId,
    ) -> Result<Vec<CustodyTaskKey>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        Ok(self
            .protection
            .target_recheck_keys(kernel, subject.user, destination))
    }

    /// Record a counterparty's signed custody statement after checking Ed25519
    /// purpose-separated signature, independent durability, distinct store ID,
    /// active approved target status, and exact bundle/body closure match.
    /// Recording a receipt keeps the version in `Protecting` until an online
    /// `CustodyReplicaCheck` verifies the remote bundle and body bytes.
    pub fn record_custody_receipt(
        &mut self,
        caller: &Caller,
        receipt: SignedCustodyReceiptV1,
        entropy: &mut impl EntropySource,
    ) -> Result<FileProtectionStatus, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.caller_subject(caller)?;
        self.protection
            .check_receipt(subject, &receipt, &self.kernel, self.store.store_id())?;
        let target = receipt.claim.target;
        let version = receipt.claim.version;
        if let Some(plan) = self.protection.plan(subject.user, target, version)
            && let Some(existing) = plan.replicas.get(&receipt.claim.destination)
            && existing.receipt == receipt.id()
        {
            return Ok(self
                .protection
                .file_status(&self.kernel, subject.user, target, version));
        }
        let event = SessionEvent::FileProtection(FileProtectionEvent::RecordReceipt {
            observer: subject,
            receipt: Box::new(receipt),
        });
        self.apply_and_persist(event, Vec::new(), entropy)?;
        Ok(self
            .protection
            .file_status(&self.kernel, subject.user, target, version))
    }

    /// Begin an online check of a custodian's sealed recovery bundle and body
    /// closure without needing the root `RecoveryPhrase` or reading local
    /// `ObjectRepository` bytes.
    pub fn begin_custody_replica_check<'a>(
        &self,
        caller: &Caller,
        destination: RecoveryTargetId,
        request: FileReadRequest<'_>,
        index: &'a DomainIndexKey,
    ) -> Result<CustodyReplicaCheck<'a>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        let target = request.target;
        let version = FileVersionId::from_fact_id(request.version);
        let plan = self
            .protection
            .plan(subject.user, target, version)
            .ok_or(IntentError::UnknownFileProtection)?;
        if !plan.replicas.contains_key(&destination) {
            return Err(IntentError::MissingCustodyReceipt);
        }
        if !self
            .protection
            .is_target_active(kernel, subject.user, destination)
        {
            return Err(IntentError::InvalidRecoveryTarget);
        }
        let handle = kernel.open_file_read(caller, request)?;
        let content = &kernel.read_file_version(&handle)?.content;
        kernel.check_domain_index_key(target.domain, index)?;
        let validation = FileBodyClosureValidation::new(content.clone().into_root(), index)?;
        Ok(CustodyReplicaCheck {
            handle,
            destination,
            profile: plan.binding.profile,
            backup: plan.binding.backup,
            bundle_object: plan.binding.bundle_object,
            expected_objects: plan.binding.body_objects.clone(),
            bundle_verified: false,
            validation,
        })
    }

    pub fn next_custody_replica_step(
        &self,
        caller: &Caller,
        check: &mut CustodyReplicaCheck<'_>,
    ) -> Result<CustodyReplicaCheckStep, IntentError> {
        self.verify_custody_replica_guard(caller, check)?;
        if !check.bundle_verified {
            return Ok(CustodyReplicaCheckStep::NeedBundle(check.bundle_object));
        }
        if let Some(binding) = check.validation.next_object() {
            return Ok(CustodyReplicaCheckStep::NeedBodyObject(binding.object_id));
        }
        Ok(CustodyReplicaCheckStep::Complete)
    }

    pub fn supply_custody_replica_bundle(
        &self,
        caller: &Caller,
        check: &mut CustodyReplicaCheck<'_>,
        bundle: &EncryptedRecoveryBundleV1,
    ) -> Result<(), IntentError> {
        self.verify_custody_replica_guard(caller, check)?;
        if check.bundle_verified {
            return Err(IntentError::InvalidCustodyReplicaCheck);
        }
        bundle.validate()?;
        if bundle.context.profile != check.profile
            || bundle.context.user != check.handle.subject().user
            || bundle.context.backup != check.backup
            || bundle.id() != check.bundle_object
        {
            return Err(IntentError::InvalidCustodyReplicaCheck);
        }
        check.bundle_verified = true;
        Ok(())
    }

    pub fn supply_custody_replica_object(
        &self,
        caller: &Caller,
        check: &mut CustodyReplicaCheck<'_>,
        object: &CipherObjectV1,
    ) -> Result<(), IntentError> {
        self.verify_custody_replica_guard(caller, check)?;
        if !check.bundle_verified || check.validation.next_object().is_none() {
            return Err(IntentError::InvalidCustodyReplicaCheck);
        }
        check.validation.supply(object)?;
        Ok(())
    }

    pub fn finish_custody_replica_check(
        &mut self,
        caller: &Caller,
        check: CustodyReplicaCheck<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileProtectionStatus, IntentError> {
        self.verify_custody_replica_guard(caller, &check)?;
        if !check.bundle_verified {
            return Err(IntentError::IncompleteCustodyReplicaCheck);
        }
        let observer = check.handle.subject();
        let owner = observer.user;
        let target = check.target();
        let version = check.version();
        let destination = check.destination;
        let backup = check.backup;
        let expected_objects = check.expected_objects;
        let body = check.validation.finish()?;
        if body.objects() != &expected_objects {
            return Err(IntentError::InvalidCustodyReplicaCheck);
        }
        let plan = self
            .protection
            .plan(owner, target, version)
            .ok_or(IntentError::UnknownFileProtection)?;
        let replica = plan
            .replicas
            .get(&destination)
            .ok_or(IntentError::MissingCustodyReceipt)?;
        if replica.phase == CustodyReplicaPhase::ReplicaVerified {
            return Ok(self
                .protection
                .file_status(&self.kernel, owner, target, version));
        }
        let event = SessionEvent::FileProtection(FileProtectionEvent::VerifyReplica {
            observer,
            target,
            version,
            destination,
            backup,
        });
        self.apply_and_persist(event, Vec::new(), entropy)?;
        Ok(self
            .protection
            .file_status(&self.kernel, owner, target, version))
    }

    /// Durably record that a replica check failed (e.g., custodian lost or
    /// corrupted data), surfacing `FileProtectionPhase::NeedsAttention` when no
    /// other active replica is verified while preserving all local originals.
    pub fn report_custody_check_failure(
        &mut self,
        caller: &Caller,
        target: ResourceRef,
        version: FileVersionId,
        destination: RecoveryTargetId,
        entropy: &mut impl EntropySource,
    ) -> Result<FileProtectionStatus, IntentError> {
        self.check_ready()?;
        let subject = self.kernel.caller_subject(caller)?;
        let plan = self
            .protection
            .plan(subject.user, target, version)
            .ok_or(IntentError::UnknownFileProtection)?;
        let replica = plan
            .replicas
            .get(&destination)
            .ok_or(IntentError::MissingCustodyReceipt)?;
        if replica.phase == CustodyReplicaPhase::CheckFailed {
            return Ok(self
                .protection
                .file_status(&self.kernel, subject.user, target, version));
        }
        let backup = plan.binding.backup;
        let event = SessionEvent::FileProtection(FileProtectionEvent::FailReplica {
            observer: subject,
            target,
            version,
            destination,
            backup,
        });
        self.apply_and_persist(event, Vec::new(), entropy)?;
        Ok(self
            .protection
            .file_status(&self.kernel, subject.user, target, version))
    }

    fn verify_custody_replica_guard(
        &self,
        caller: &Caller,
        check: &CustodyReplicaCheck<'_>,
    ) -> Result<(), IntentError> {
        let kernel = self.kernel()?;
        if kernel.caller_subject(caller)? != check.handle.subject() {
            return Err(RuleError::WrongSubject.into());
        }
        kernel.read_file_version(&check.handle)?;
        let owner = check.handle.subject().user;
        let plan = self
            .protection
            .plan(owner, check.target(), check.version())
            .ok_or(IntentError::UnknownFileProtection)?;
        if plan.binding.profile != check.profile
            || plan.binding.backup != check.backup
            || plan.binding.bundle_object != check.bundle_object
            || plan.binding.body_objects != check.expected_objects
        {
            return Err(IntentError::FileProtectionConflict);
        }
        if !plan.replicas.contains_key(&check.destination) {
            return Err(IntentError::MissingCustodyReceipt);
        }
        if !self
            .protection
            .is_target_active(kernel, owner, check.destination)
        {
            return Err(IntentError::InvalidRecoveryTarget);
        }
        Ok(())
    }

    pub(crate) fn apply_and_persist(
        &mut self,
        event: SessionEvent,
        writes: Vec<replica_kernel::repository::RecordWrite>,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        let protection_user = match &event {
            SessionEvent::RecoveryTarget(RecoveryTargetEvent::Approve { approver, .. }) => {
                Some(approver.user)
            }
            SessionEvent::RecoveryTarget(RecoveryTargetEvent::Revoke { revoker, .. }) => {
                Some(revoker.user)
            }
            SessionEvent::FileProtection(FileProtectionEvent::Prepare(binding)) => {
                Some(binding.requester.user)
            }
            SessionEvent::FileProtection(
                FileProtectionEvent::RecordReceipt { observer, .. }
                | FileProtectionEvent::VerifyReplica { observer, .. }
                | FileProtectionEvent::FailReplica { observer, .. },
            ) => Some(observer.user),
            _ => None,
        };
        event.apply(
            &mut self.kernel,
            &mut self.retention,
            &mut self.work,
            &mut self.user_setup,
            &mut self.control_work,
            &mut self.protection,
            &mut self.custody,
            &mut self.outbox,
            &mut self.pairing,
            &mut self.invitations,
            &mut self.seal_cache,
            &mut self.key_shards,
            &mut self.write_grants,
            &self.store,
        )?;
        self.blocked = true;
        let result = self.persist_event(event, writes, entropy);
        if let Some(user) = protection_user {
            self.protection_changes.changed(user);
        }
        result
    }
}
