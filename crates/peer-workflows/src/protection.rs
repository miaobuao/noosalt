use std::collections::BTreeMap;

use protocol_crypto::{verify_custody_receipt_signature, verify_ed25519_public_key};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::recovery::{
    CustodyActor, CustodyDurability, EncryptedRecoveryBundleV1, SignedCustodyReceiptV1,
};
use protocol_types::{
    BackupId, CanonicalSet, FileVersionId, LocalRecordId, LocalStoreId, ObjectId,
    ProtocolProfileId, RecoveryTargetId, ResourceRef, RetentionRootId, UserId,
};
use replica_kernel::objects::FileBodyClosureValidation;
use replica_kernel::repository::Repository;
use replica_kernel::retention::{ProtectionReason, ProtectionRoot};
use replica_kernel::{FileReadHandle, Kernel, RuleError, Subject};

use crate::IntentError;
use crate::store::EncryptedStore;

mod changes;
pub use changes::ProtectionChanged;
pub(crate) use changes::ProtectionChanges;

pub(crate) const BUNDLE_PURPOSE: LocalRecordPurpose = LocalRecordPurpose::RecoveryBundle;

/// Unique key identifying one version's custody work against one approved
/// recovery target destination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CustodyTaskKey {
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub destination: RecoveryTargetId,
}

impl CustodyTaskKey {
    fn sort_key(
        &self,
    ) -> (
        protocol_types::AccessDomainId,
        protocol_types::ResourceId,
        FileVersionId,
        RecoveryTargetId,
    ) {
        (
            self.target.domain,
            self.target.resource,
            self.version,
            self.destination,
        )
    }
}

impl Ord for CustodyTaskKey {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.sort_key().cmp(&other.sort_key())
    }
}

impl PartialOrd for CustodyTaskKey {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Runtime custody action derived from `ProtectionIndex` for an active
/// approved target and existing protection plan.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyTaskKind {
    UploadAndVerify,
    Verify,
    RepairAndVerify,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PendingCustodyTask {
    pub key: CustodyTaskKey,
    pub actor: CustodyActor,
    pub backup: BackupId,
    pub kind: CustodyTaskKind,
}

/// Approved encrypted-backup destination specification. Same-device/disk paths
/// and evictable browser origins are rejected before persisting approval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryTargetSpec {
    pub actor: CustodyActor,
    pub durability: CustodyDurability,
}

impl RecoveryTargetSpec {
    pub(crate) fn validate_static(&self, owner: UserId) -> Result<(), IntentError> {
        if !self.durability.is_independent_durable() {
            return Err(IntentError::InvalidRecoveryTarget);
        }
        match self.actor {
            CustodyActor::PeerDevice(peer) => {
                if peer.user != owner {
                    return Err(RuleError::WrongSubject.into());
                }
                verify_ed25519_public_key(peer.device.as_bytes())?;
            }
            CustodyActor::Custodian(custodian) => {
                verify_ed25519_public_key(custodian.as_bytes())?;
            }
        }
        Ok(())
    }
}

impl WireValue for RecoveryTargetSpec {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.actor.encode(encoder);
        self.durability.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let spec = Self {
            actor: CustodyActor::decode(decoder)?,
            durability: CustodyDurability::decode(decoder)?,
        };
        if !spec.durability.is_independent_durable() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(spec)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryTargetPhase {
    Approved,
    Revoked,
}

impl WireValue for RecoveryTargetPhase {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::Approved => 0,
            Self::Revoked => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Approved),
            1 => Ok(Self::Revoked),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Current approval and live eligibility of an encrypted-backup destination.
/// Peer-device destinations automatically lose `active` when retired or forked.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryTargetStatus {
    pub id: RecoveryTargetId,
    pub spec: RecoveryTargetSpec,
    pub phase: RecoveryTargetPhase,
    pub active: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyReplicaPhase {
    /// Counterparty custody statement verified, but actual remote bundle and
    /// body closure have not yet been verified on the current custodian store.
    ReceiptRecorded,
    /// Remote bundle and full encrypted body closure verified against the live
    /// version root and domain index key. Still not permanent loss immunity.
    ReplicaVerified,
    /// Counterparty failed a replica check (unreachable, missing, or corrupt).
    CheckFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CustodyReplicaStatus {
    pub destination: RecoveryTargetId,
    pub actor: CustodyActor,
    pub custodian_store: LocalStoreId,
    pub receipt: ObjectId,
    pub phase: CustodyReplicaPhase,
    pub target_active: bool,
}

/// Orthogonal version-protection dimension. Never implies full local body
/// availability (tracked separately) or permanent immunity against data loss.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileProtectionPhase {
    LocalOnly,
    Protecting,
    ExtraReplicaVerified,
    NeedsAttention,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileProtectionStatus {
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub phase: FileProtectionPhase,
    pub backup: Option<BackupId>,
    pub bundle_object: Option<ObjectId>,
    pub body_objects: Option<CanonicalSet<ObjectId>>,
    pub replicas: Vec<CustodyReplicaStatus>,
}

/// Next ciphertext artifact needed from the remote custodian during an online
/// replica check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyReplicaCheckStep {
    NeedBundle(ObjectId),
    NeedBodyObject(ObjectId),
    Complete,
}

/// Live online verification of a custodian's sealed recovery bundle and full
/// encrypted body closure, without needing the root `RecoveryPhrase` or reading
/// local `ObjectRepository` bytes.
#[must_use = "complete the replica check or drop it without mutating protection state"]
pub struct CustodyReplicaCheck<'a> {
    pub(crate) handle: FileReadHandle,
    pub(crate) destination: RecoveryTargetId,
    pub(crate) profile: ProtocolProfileId,
    pub(crate) backup: BackupId,
    pub(crate) bundle_object: ObjectId,
    pub(crate) expected_objects: CanonicalSet<ObjectId>,
    pub(crate) bundle_verified: bool,
    pub(crate) validation: FileBodyClosureValidation<'a>,
}

impl CustodyReplicaCheck<'_> {
    pub fn destination(&self) -> RecoveryTargetId {
        self.destination
    }

    pub fn target(&self) -> ResourceRef {
        self.handle.target()
    }

    pub fn version(&self) -> FileVersionId {
        FileVersionId::from_fact_id(self.handle.version())
    }

    pub fn backup(&self) -> BackupId {
        self.backup
    }

    pub fn bundle_object(&self) -> ObjectId {
        self.bundle_object
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StoredRecoveryBundle {
    pub owner: UserId,
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub backup: BackupId,
    pub bundle: EncryptedRecoveryBundleV1,
}

impl StoredRecoveryBundle {
    pub fn key(
        store: &EncryptedStore<impl Repository>,
        owner: UserId,
        backup: BackupId,
    ) -> Result<LocalRecordId, IntentError> {
        let mut encoder = Encoder::default();
        encoder.array(3);
        SchemaVersion.encode(&mut encoder);
        owner.encode(&mut encoder);
        backup.encode(&mut encoder);
        store.record_key(BUNDLE_PURPOSE, &encoder.into_bytes())
    }

    pub fn load(
        store: &EncryptedStore<impl Repository>,
        binding: &FileProtectionBinding,
    ) -> Result<EncryptedRecoveryBundleV1, IntentError> {
        let key = Self::key(store, binding.requester.user, binding.backup)?;
        let Some((record, stored)) = store.read::<Self>(key, BUNDLE_PURPOSE)? else {
            return Err(store.fail_session_state());
        };
        if stored.revision != RecordRevision::FIRST
            || record.owner != binding.requester.user
            || record.target != binding.target
            || record.version != binding.version
            || record.backup != binding.backup
            || record.bundle.context.profile != binding.profile
            || record.bundle.id() != binding.bundle_object
        {
            return Err(store.fail_session_state());
        }
        store.check_committed_effect(key, stored.revision)?;
        Ok(record.bundle)
    }
}

impl WireValue for StoredRecoveryBundle {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.owner.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        self.backup.encode(encoder);
        self.bundle.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let record = Self {
            owner: UserId::decode(decoder)?,
            target: ResourceRef::decode(decoder)?,
            version: FileVersionId::decode(decoder)?,
            backup: BackupId::decode(decoder)?,
            bundle: EncryptedRecoveryBundleV1::decode(decoder)?,
        };
        record.bundle.validate()?;
        if record.bundle.context.user != record.owner
            || record.bundle.context.backup != record.backup
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(record)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecoveryTargetEvent {
    Approve {
        approver: Subject,
        id: RecoveryTargetId,
        spec: RecoveryTargetSpec,
    },
    Revoke {
        revoker: Subject,
        id: RecoveryTargetId,
    },
}

impl WireValue for RecoveryTargetEvent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Approve { approver, id, spec } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                approver.encode(encoder);
                id.encode(encoder);
                spec.encode(encoder);
            }
            Self::Revoke { revoker, id } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                revoker.encode(encoder);
                id.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (5, 0) => {
                let approver = Subject::decode(decoder)?;
                let id = RecoveryTargetId::decode(decoder)?;
                let spec = RecoveryTargetSpec::decode(decoder)?;
                if let CustodyActor::PeerDevice(peer) = spec.actor
                    && (peer.user != approver.user || peer.device == approver.device)
                {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Approve { approver, id, spec })
            }
            (4, 1) => Ok(Self::Revoke {
                revoker: Subject::decode(decoder)?,
                id: RecoveryTargetId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FileProtectionBinding {
    pub requester: Subject,
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub profile: ProtocolProfileId,
    pub backup: BackupId,
    pub bundle_object: ObjectId,
    pub body_objects: CanonicalSet<ObjectId>,
}

impl FileProtectionBinding {
    pub fn protection_root(&self) -> ProtectionRoot {
        ProtectionRoot {
            id: RetentionRootId::for_recovery_bundle(self.requester.user, self.backup),
            reason: ProtectionReason::RecoveryMaterial,
            objects: self.body_objects.clone(),
        }
    }
}

impl WireValue for FileProtectionBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.requester.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        self.profile.encode(encoder);
        self.backup.encode(encoder);
        self.bundle_object.encode(encoder);
        self.body_objects.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let binding = Self {
            requester: Subject::decode(decoder)?,
            target: ResourceRef::decode(decoder)?,
            version: FileVersionId::decode(decoder)?,
            profile: ProtocolProfileId::decode(decoder)?,
            backup: BackupId::decode(decoder)?,
            bundle_object: ObjectId::decode(decoder)?,
            body_objects: CanonicalSet::decode(decoder)?,
        };
        if binding.body_objects.as_slice().is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(binding)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum FileProtectionEvent {
    Prepare(Box<FileProtectionBinding>),
    RecordReceipt {
        observer: Subject,
        receipt: Box<SignedCustodyReceiptV1>,
    },
    VerifyReplica {
        observer: Subject,
        target: ResourceRef,
        version: FileVersionId,
        destination: RecoveryTargetId,
        backup: BackupId,
    },
    FailReplica {
        observer: Subject,
        target: ResourceRef,
        version: FileVersionId,
        destination: RecoveryTargetId,
        backup: BackupId,
    },
}

impl WireValue for FileProtectionEvent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Prepare(binding) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                binding.encode(encoder);
            }
            Self::RecordReceipt { observer, receipt } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                observer.encode(encoder);
                receipt.encode(encoder);
            }
            Self::VerifyReplica {
                observer,
                target,
                version,
                destination,
                backup,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                observer.encode(encoder);
                target.encode(encoder);
                version.encode(encoder);
                destination.encode(encoder);
                backup.encode(encoder);
            }
            Self::FailReplica {
                observer,
                target,
                version,
                destination,
                backup,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                observer.encode(encoder);
                target.encode(encoder);
                version.encode(encoder);
                destination.encode(encoder);
                backup.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (3, 0) => Ok(Self::Prepare(Box::new(FileProtectionBinding::decode(
                decoder,
            )?))),
            (4, 1) => {
                let observer = Subject::decode(decoder)?;
                let receipt = Box::new(SignedCustodyReceiptV1::decode(decoder)?);
                if observer.user != receipt.claim.owner {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::RecordReceipt { observer, receipt })
            }
            (7, 2) => Ok(Self::VerifyReplica {
                observer: Subject::decode(decoder)?,
                target: ResourceRef::decode(decoder)?,
                version: FileVersionId::decode(decoder)?,
                destination: RecoveryTargetId::decode(decoder)?,
                backup: BackupId::decode(decoder)?,
            }),
            (7, 3) => Ok(Self::FailReplica {
                observer: Subject::decode(decoder)?,
                target: ResourceRef::decode(decoder)?,
                version: FileVersionId::decode(decoder)?,
                destination: RecoveryTargetId::decode(decoder)?,
                backup: BackupId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StoredTarget {
    id: RecoveryTargetId,
    spec: RecoveryTargetSpec,
    phase: RecoveryTargetPhase,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StoredReplica {
    pub destination: RecoveryTargetId,
    pub actor: CustodyActor,
    pub custodian_store: LocalStoreId,
    pub receipt: ObjectId,
    pub phase: CustodyReplicaPhase,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct FileProtectionPlan {
    pub binding: FileProtectionBinding,
    pub replicas: BTreeMap<RecoveryTargetId, StoredReplica>,
}

type PlanKey = (
    UserId,
    protocol_types::AccessDomainId,
    protocol_types::ResourceId,
    FileVersionId,
);

fn plan_key(owner: UserId, target: ResourceRef, version: FileVersionId) -> PlanKey {
    (owner, target.domain, target.resource, version)
}

/// Recomputed from authenticated session journal observations; never trusts
/// unverified local records or treats receipts as permanent data retention.
#[derive(Default)]
pub(crate) struct ProtectionIndex {
    targets: BTreeMap<(UserId, RecoveryTargetId), StoredTarget>,
    plans: BTreeMap<PlanKey, FileProtectionPlan>,
    backups: BTreeMap<(UserId, BackupId), (ResourceRef, FileVersionId)>,
}

impl ProtectionIndex {
    fn stored_target_active(kernel: &Kernel, owner: UserId, target: &StoredTarget) -> bool {
        if target.phase != RecoveryTargetPhase::Approved
            || !target.spec.durability.is_independent_durable()
        {
            return false;
        }
        match target.spec.actor {
            CustodyActor::Custodian(_) => true,
            CustodyActor::PeerDevice(peer) => {
                peer.user == owner
                    && kernel
                        .identity(owner)
                        .is_ok_and(|identity| identity.current_device(peer.device).is_ok())
            }
        }
    }

    pub fn is_target_active(&self, kernel: &Kernel, owner: UserId, id: RecoveryTargetId) -> bool {
        self.targets
            .get(&(owner, id))
            .is_some_and(|target| Self::stored_target_active(kernel, owner, target))
    }

    pub fn has_active_target(&self, kernel: &Kernel, owner: UserId) -> bool {
        self.targets
            .range(
                (owner, RecoveryTargetId::from_bytes([0; 32]))
                    ..=(owner, RecoveryTargetId::from_bytes([0xff; 32])),
            )
            .any(|(_, target)| Self::stored_target_active(kernel, owner, target))
    }

    pub fn target_status(
        &self,
        kernel: &Kernel,
        owner: UserId,
        id: RecoveryTargetId,
    ) -> Option<RecoveryTargetStatus> {
        let target = self.targets.get(&(owner, id))?;
        Some(RecoveryTargetStatus {
            id: target.id,
            spec: target.spec,
            phase: target.phase,
            active: Self::stored_target_active(kernel, owner, target),
        })
    }

    pub fn target_statuses(&self, kernel: &Kernel, owner: UserId) -> Vec<RecoveryTargetStatus> {
        self.targets
            .range(
                (owner, RecoveryTargetId::from_bytes([0; 32]))
                    ..=(owner, RecoveryTargetId::from_bytes([0xff; 32])),
            )
            .map(|(_, target)| RecoveryTargetStatus {
                id: target.id,
                spec: target.spec,
                phase: target.phase,
                active: Self::stored_target_active(kernel, owner, target),
            })
            .collect()
    }

    pub fn plan(
        &self,
        owner: UserId,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Option<&FileProtectionPlan> {
        self.plans.get(&plan_key(owner, target, version))
    }

    pub fn backup_used(&self, owner: UserId, backup: BackupId) -> bool {
        self.backups.contains_key(&(owner, backup))
    }

    pub fn file_status(
        &self,
        kernel: &Kernel,
        owner: UserId,
        target: ResourceRef,
        version: FileVersionId,
    ) -> FileProtectionStatus {
        let Some(plan) = self.plans.get(&plan_key(owner, target, version)) else {
            return FileProtectionStatus {
                target,
                version,
                phase: FileProtectionPhase::LocalOnly,
                backup: None,
                bundle_object: None,
                body_objects: None,
                replicas: Vec::new(),
            };
        };
        self.status_for_plan(kernel, owner, plan)
    }

    fn owner_plans(&self, owner: UserId) -> impl Iterator<Item = &FileProtectionPlan> {
        let min_domain = protocol_types::AccessDomainId::from_bytes([0; 32]);
        let max_domain = protocol_types::AccessDomainId::from_bytes([0xff; 32]);
        let min_res = protocol_types::ResourceId::from_bytes([0; 32]);
        let max_res = protocol_types::ResourceId::from_bytes([0xff; 32]);
        let min_ver = FileVersionId::from_fact_id(protocol_types::FactId::from_object_id(
            ObjectId::from_bytes([0; 32]),
        ));
        let max_ver = FileVersionId::from_fact_id(protocol_types::FactId::from_object_id(
            ObjectId::from_bytes([0xff; 32]),
        ));
        self.plans
            .range((owner, min_domain, min_res, min_ver)..=(owner, max_domain, max_res, max_ver))
            .map(|(_, plan)| plan)
    }

    pub fn user_file_statuses(&self, kernel: &Kernel, owner: UserId) -> Vec<FileProtectionStatus> {
        self.owner_plans(owner)
            .map(|plan| self.status_for_plan(kernel, owner, plan))
            .collect()
    }

    fn task_for_plan_target(
        target: &StoredTarget,
        plan: &FileProtectionPlan,
        include_verified_recheck: bool,
    ) -> Option<PendingCustodyTask> {
        let kind = match plan.replicas.get(&target.id) {
            None => CustodyTaskKind::UploadAndVerify,
            Some(replica) => match replica.phase {
                CustodyReplicaPhase::ReceiptRecorded => CustodyTaskKind::Verify,
                CustodyReplicaPhase::CheckFailed => CustodyTaskKind::RepairAndVerify,
                CustodyReplicaPhase::ReplicaVerified if include_verified_recheck => {
                    CustodyTaskKind::Verify
                }
                CustodyReplicaPhase::ReplicaVerified => return None,
            },
        };
        Some(PendingCustodyTask {
            key: CustodyTaskKey {
                target: plan.binding.target,
                version: plan.binding.version,
                destination: target.id,
            },
            actor: target.spec.actor,
            backup: plan.binding.backup,
            kind,
        })
    }

    pub fn pending_tasks(&self, kernel: &Kernel, owner: UserId) -> Vec<PendingCustodyTask> {
        let active_targets: Vec<&StoredTarget> = self
            .targets
            .range(
                (owner, RecoveryTargetId::from_bytes([0; 32]))
                    ..=(owner, RecoveryTargetId::from_bytes([0xff; 32])),
            )
            .filter_map(|(_, target)| {
                Self::stored_target_active(kernel, owner, target).then_some(target)
            })
            .collect();
        if active_targets.is_empty() {
            return Vec::new();
        }
        let mut tasks = Vec::new();
        for plan in self.owner_plans(owner) {
            for target in &active_targets {
                if let Some(task) = Self::task_for_plan_target(target, plan, false) {
                    tasks.push(task);
                }
            }
        }
        tasks.sort_by_key(|task| task.key);
        tasks
    }

    pub fn task_for(
        &self,
        kernel: &Kernel,
        owner: UserId,
        key: CustodyTaskKey,
    ) -> Option<PendingCustodyTask> {
        let target = self.targets.get(&(owner, key.destination))?;
        if !Self::stored_target_active(kernel, owner, target) {
            return None;
        }
        let plan = self.plans.get(&plan_key(owner, key.target, key.version))?;
        Self::task_for_plan_target(target, plan, false)
    }

    pub fn recheck_task(
        &self,
        kernel: &Kernel,
        owner: UserId,
        key: CustodyTaskKey,
    ) -> Option<PendingCustodyTask> {
        let target = self.targets.get(&(owner, key.destination))?;
        if !Self::stored_target_active(kernel, owner, target) {
            return None;
        }
        let plan = self.plans.get(&plan_key(owner, key.target, key.version))?;
        Self::task_for_plan_target(target, plan, true)
    }

    pub fn target_recheck_keys(
        &self,
        kernel: &Kernel,
        owner: UserId,
        destination: RecoveryTargetId,
    ) -> Vec<CustodyTaskKey> {
        let Some(target) = self.targets.get(&(owner, destination)) else {
            return Vec::new();
        };
        if !Self::stored_target_active(kernel, owner, target) {
            return Vec::new();
        }
        self.owner_plans(owner)
            .filter_map(|plan| {
                plan.replicas
                    .get(&destination)
                    .filter(|replica| replica.phase == CustodyReplicaPhase::ReplicaVerified)
                    .map(|_| CustodyTaskKey {
                        target: plan.binding.target,
                        version: plan.binding.version,
                        destination,
                    })
            })
            .collect()
    }

    fn status_for_plan(
        &self,
        kernel: &Kernel,
        owner: UserId,
        plan: &FileProtectionPlan,
    ) -> FileProtectionStatus {
        let mut any_verified_active = false;
        let mut any_attention_replica = false;
        let mut replicas = Vec::with_capacity(plan.replicas.len());
        for replica in plan.replicas.values() {
            let target_active = self.is_target_active(kernel, owner, replica.destination);
            if replica.phase == CustodyReplicaPhase::ReplicaVerified && target_active {
                any_verified_active = true;
            }
            if replica.phase == CustodyReplicaPhase::CheckFailed || !target_active {
                any_attention_replica = true;
            }
            replicas.push(CustodyReplicaStatus {
                destination: replica.destination,
                actor: replica.actor,
                custodian_store: replica.custodian_store,
                receipt: replica.receipt,
                phase: replica.phase,
                target_active,
            });
        }
        let phase = if any_verified_active {
            FileProtectionPhase::ExtraReplicaVerified
        } else if any_attention_replica || !self.has_active_target(kernel, owner) {
            FileProtectionPhase::NeedsAttention
        } else {
            FileProtectionPhase::Protecting
        };
        FileProtectionStatus {
            target: plan.binding.target,
            version: plan.binding.version,
            phase,
            backup: Some(plan.binding.backup),
            bundle_object: Some(plan.binding.bundle_object),
            body_objects: Some(plan.binding.body_objects.clone()),
            replicas,
        }
    }

    pub fn apply_target_event(
        &mut self,
        event: &RecoveryTargetEvent,
        kernel: &Kernel,
    ) -> Result<(), IntentError> {
        match event {
            RecoveryTargetEvent::Approve { approver, id, spec } => {
                kernel
                    .identity(approver.user)?
                    .current_device(approver.device)?;
                spec.validate_static(approver.user)?;
                if let CustodyActor::PeerDevice(peer) = spec.actor {
                    if peer.device == approver.device {
                        return Err(IntentError::InvalidRecoveryTarget);
                    }
                    kernel
                        .identity(approver.user)?
                        .current_device(peer.device)?;
                }
                if self.targets.contains_key(&(approver.user, *id)) {
                    return Err(IntentError::RecoveryTargetConflict);
                }
                self.targets.insert(
                    (approver.user, *id),
                    StoredTarget {
                        id: *id,
                        spec: *spec,
                        phase: RecoveryTargetPhase::Approved,
                    },
                );
                Ok(())
            }
            RecoveryTargetEvent::Revoke { revoker, id } => {
                kernel
                    .identity(revoker.user)?
                    .current_device(revoker.device)?;
                let target = self
                    .targets
                    .get_mut(&(revoker.user, *id))
                    .ok_or(IntentError::UnknownRecoveryTarget)?;
                if target.phase != RecoveryTargetPhase::Approved {
                    return Err(IntentError::RecoveryTargetConflict);
                }
                target.phase = RecoveryTargetPhase::Revoked;
                Ok(())
            }
        }
    }

    pub fn check_prepare(
        &self,
        binding: &FileProtectionBinding,
        kernel: &Kernel,
    ) -> Result<(), IntentError> {
        let owner = binding.requester.user;
        kernel
            .identity(owner)?
            .current_device(binding.requester.device)?;
        if binding.body_objects.as_slice().is_empty() {
            return Err(IntentError::FileProtectionConflict);
        }
        if self
            .plans
            .contains_key(&plan_key(owner, binding.target, binding.version))
            || self.backups.contains_key(&(owner, binding.backup))
        {
            return Err(IntentError::FileProtectionConflict);
        }
        if !self.has_active_target(kernel, owner) {
            return Err(IntentError::NoApprovedRecoveryTarget);
        }
        Ok(())
    }

    pub fn record_prepared(&mut self, binding: FileProtectionBinding) {
        let owner = binding.requester.user;
        let target = binding.target;
        let version = binding.version;
        let backup = binding.backup;
        self.backups.insert((owner, backup), (target, version));
        self.plans.insert(
            plan_key(owner, target, version),
            FileProtectionPlan {
                binding,
                replicas: BTreeMap::new(),
            },
        );
    }

    pub fn check_receipt(
        &self,
        observer: Subject,
        receipt: &SignedCustodyReceiptV1,
        kernel: &Kernel,
        local_store: LocalStoreId,
    ) -> Result<(), IntentError> {
        if observer.user != receipt.claim.owner {
            return Err(RuleError::WrongSubject.into());
        }
        kernel
            .identity(observer.user)?
            .current_device(observer.device)?;
        verify_custody_receipt_signature(receipt)?;
        if !receipt.claim.durability.is_independent_durable()
            || receipt.claim.custodian_store == local_store
        {
            return Err(IntentError::InvalidCustodyReceipt);
        }
        if let CustodyActor::PeerDevice(peer) = receipt.claim.actor
            && peer.device == observer.device
        {
            return Err(IntentError::InvalidCustodyReceipt);
        }
        let target = self
            .targets
            .get(&(observer.user, receipt.claim.destination))
            .ok_or(IntentError::UnknownRecoveryTarget)?;
        if target.spec.actor != receipt.claim.actor
            || !Self::stored_target_active(kernel, observer.user, target)
        {
            return Err(IntentError::InvalidCustodyReceipt);
        }
        let plan = self
            .plans
            .get(&plan_key(
                observer.user,
                receipt.claim.target,
                receipt.claim.version,
            ))
            .ok_or(IntentError::UnknownFileProtection)?;
        if plan.binding.profile != receipt.claim.profile
            || plan.binding.backup != receipt.claim.backup
            || plan.binding.bundle_object != receipt.claim.bundle_object
            || plan.binding.body_objects != receipt.claim.body_objects
        {
            return Err(IntentError::InvalidCustodyReceipt);
        }
        Ok(())
    }

    pub fn apply_protection_event(
        &mut self,
        event: &FileProtectionEvent,
        kernel: &Kernel,
        local_store: LocalStoreId,
    ) -> Result<(), IntentError> {
        match event {
            FileProtectionEvent::Prepare(binding) => {
                self.check_prepare(binding, kernel)?;
                self.record_prepared((**binding).clone());
                Ok(())
            }
            FileProtectionEvent::RecordReceipt { observer, receipt } => {
                self.check_receipt(*observer, receipt, kernel, local_store)?;
                let plan = self
                    .plans
                    .get_mut(&plan_key(
                        observer.user,
                        receipt.claim.target,
                        receipt.claim.version,
                    ))
                    .ok_or(IntentError::UnknownFileProtection)?;
                let receipt_id = receipt.id();
                let phase = match plan.replicas.get(&receipt.claim.destination) {
                    Some(existing) if existing.receipt == receipt_id => {
                        return Err(IntentError::FileProtectionConflict);
                    }
                    Some(existing) if existing.phase == CustodyReplicaPhase::CheckFailed => {
                        CustodyReplicaPhase::CheckFailed
                    }
                    _ => CustodyReplicaPhase::ReceiptRecorded,
                };
                plan.replicas.insert(
                    receipt.claim.destination,
                    StoredReplica {
                        destination: receipt.claim.destination,
                        actor: receipt.claim.actor,
                        custodian_store: receipt.claim.custodian_store,
                        receipt: receipt_id,
                        phase,
                    },
                );
                Ok(())
            }
            FileProtectionEvent::VerifyReplica {
                observer,
                target,
                version,
                destination,
                backup,
            } => {
                kernel
                    .identity(observer.user)?
                    .current_device(observer.device)?;
                if !self.is_target_active(kernel, observer.user, *destination) {
                    return Err(IntentError::InvalidRecoveryTarget);
                }
                let plan = self
                    .plans
                    .get_mut(&plan_key(observer.user, *target, *version))
                    .ok_or(IntentError::UnknownFileProtection)?;
                if plan.binding.backup != *backup {
                    return Err(IntentError::FileProtectionConflict);
                }
                let replica = plan
                    .replicas
                    .get_mut(destination)
                    .ok_or(IntentError::MissingCustodyReceipt)?;
                if replica.phase == CustodyReplicaPhase::ReplicaVerified {
                    return Err(IntentError::FileProtectionConflict);
                }
                replica.phase = CustodyReplicaPhase::ReplicaVerified;
                Ok(())
            }
            FileProtectionEvent::FailReplica {
                observer,
                target,
                version,
                destination,
                backup,
            } => {
                kernel
                    .identity(observer.user)?
                    .current_device(observer.device)?;
                let plan = self
                    .plans
                    .get_mut(&plan_key(observer.user, *target, *version))
                    .ok_or(IntentError::UnknownFileProtection)?;
                if plan.binding.backup != *backup {
                    return Err(IntentError::FileProtectionConflict);
                }
                let replica = plan
                    .replicas
                    .get_mut(destination)
                    .ok_or(IntentError::MissingCustodyReceipt)?;
                if replica.phase == CustodyReplicaPhase::CheckFailed {
                    return Err(IntentError::FileProtectionConflict);
                }
                replica.phase = CustodyReplicaPhase::CheckFailed;
                Ok(())
            }
        }
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.array(self.targets.len() as u64);
        for (&(owner, _), target) in &self.targets {
            encoder.array(4);
            owner.encode(encoder);
            target.id.encode(encoder);
            target.spec.encode(encoder);
            target.phase.encode(encoder);
        }
        encoder.array(self.plans.len() as u64);
        for plan in self.plans.values() {
            encoder.array(2);
            plan.binding.encode(encoder);
            encoder.array(plan.replicas.len() as u64);
            for replica in plan.replicas.values() {
                encoder.array(5);
                replica.destination.encode(encoder);
                replica.actor.encode(encoder);
                replica.custodian_store.encode(encoder);
                replica.receipt.encode(encoder);
                encoder.unsigned(match replica.phase {
                    CustodyReplicaPhase::ReceiptRecorded => 0,
                    CustodyReplicaPhase::ReplicaVerified => 1,
                    CustodyReplicaPhase::CheckFailed => 2,
                });
            }
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let target_count = decoder.array_len()?;
        let mut targets = BTreeMap::new();
        for _ in 0..target_count {
            decoder.array(4)?;
            let owner = UserId::decode(decoder)?;
            let id = RecoveryTargetId::decode(decoder)?;
            let spec = RecoveryTargetSpec::decode(decoder)?;
            let phase = RecoveryTargetPhase::decode(decoder)?;
            if targets
                .insert((owner, id), StoredTarget { id, spec, phase })
                .is_some()
            {
                return Err(DecodeError::InvalidValue);
            }
        }
        let plan_count = decoder.array_len()?;
        let mut plans = BTreeMap::new();
        let mut backups = BTreeMap::new();
        for _ in 0..plan_count {
            decoder.array(2)?;
            let binding = FileProtectionBinding::decode(decoder)?;
            let replica_count = decoder.array_len()?;
            let mut replicas = BTreeMap::new();
            for _ in 0..replica_count {
                decoder.array(5)?;
                let destination = RecoveryTargetId::decode(decoder)?;
                let actor = CustodyActor::decode(decoder)?;
                let custodian_store = LocalStoreId::decode(decoder)?;
                let receipt = ObjectId::decode(decoder)?;
                let phase = match decoder.unsigned()? {
                    0 => CustodyReplicaPhase::ReceiptRecorded,
                    1 => CustodyReplicaPhase::ReplicaVerified,
                    2 => CustodyReplicaPhase::CheckFailed,
                    _ => return Err(DecodeError::UnsupportedProfile),
                };
                if replicas
                    .insert(
                        destination,
                        StoredReplica {
                            destination,
                            actor,
                            custodian_store,
                            receipt,
                            phase,
                        },
                    )
                    .is_some()
                {
                    return Err(DecodeError::InvalidValue);
                }
            }
            let owner = binding.requester.user;
            let key = plan_key(owner, binding.target, binding.version);
            if backups
                .insert((owner, binding.backup), (binding.target, binding.version))
                .is_some()
            {
                return Err(DecodeError::InvalidValue);
            }
            if plans
                .insert(key, FileProtectionPlan { binding, replicas })
                .is_some()
            {
                return Err(DecodeError::InvalidValue);
            }
        }
        Ok(Self {
            targets,
            plans,
            backups,
        })
    }
}

#[cfg(test)]
mod tests;
