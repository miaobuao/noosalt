use std::collections::BTreeMap;

use protocol_crypto::{
    CustodianSigner, CustodianSigningKey, DeviceSigner, DeviceSigningKey,
    verify_custody_receipt_signature, verify_ed25519_public_key,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::recovery::{
    CustodyActor, CustodyDurability, EncryptedRecoveryBundleV1, SignedCustodyReceiptV1,
};
use protocol_types::replication::{CustodyBackupEntryV1, CustodyBackupInventory};
use protocol_types::{
    BackupId, CanonicalSet, FileVersionId, LocalRecordId, LocalStoreId, ObjectId,
    ProtocolProfileId, RecoveryTargetId, ResourceRef, RetentionRootId, UserId,
};
use replica_kernel::repository::Repository;
use replica_kernel::retention::{ProtectionReason, ProtectionRoot};
use replica_kernel::{Kernel, RuleError, Subject};

use crate::IntentError;
use crate::store::EncryptedStore;

pub(crate) const CUSTODY_BUNDLE_PURPOSE: LocalRecordPurpose = LocalRecordPurpose::CustodyBundle;

/// Custodian-side policy for holding ciphertext recovery bundles and body
/// objects on behalf of `owner`. Grants zero Space membership or read keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalCustodySpec {
    pub owner: UserId,
    pub actor: CustodyActor,
    pub durability: CustodyDurability,
}

impl LocalCustodySpec {
    pub(crate) fn validate_for_approver(&self, approver: Subject) -> Result<(), IntentError> {
        if !self.durability.is_independent_durable() {
            return Err(IntentError::InvalidCustodyService);
        }
        verify_ed25519_public_key(self.owner.as_bytes())?;
        match self.actor {
            CustodyActor::PeerDevice(subject) => {
                if subject != approver || self.owner != approver.user {
                    return Err(RuleError::WrongSubject.into());
                }
                verify_ed25519_public_key(subject.device.as_bytes())?;
            }
            CustodyActor::Custodian(custodian) => {
                verify_ed25519_public_key(custodian.as_bytes())?;
            }
        }
        Ok(())
    }
}

impl WireValue for LocalCustodySpec {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.owner.encode(encoder);
        self.actor.encode(encoder);
        self.durability.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let spec = Self {
            owner: UserId::decode(decoder)?,
            actor: CustodyActor::decode(decoder)?,
            durability: CustodyDurability::decode(decoder)?,
        };
        if !spec.durability.is_independent_durable() {
            return Err(DecodeError::InvalidValue);
        }
        if let CustodyActor::PeerDevice(subject) = spec.actor
            && subject.user != spec.owner
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(spec)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalCustodyPhase {
    Approved,
    Revoked,
}

impl WireValue for LocalCustodyPhase {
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

/// Current approval and live eligibility of a local custody destination.
/// Revocation stops new offers, receipts, and live replica checks while
/// preserving already-stored ciphertext bundles for cold root recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalCustodyStatus {
    pub destination: RecoveryTargetId,
    pub approver: Subject,
    pub spec: LocalCustodySpec,
    pub phase: LocalCustodyPhase,
    pub active: bool,
}

/// Purpose-restricted signer selection for issuing `SignedCustodyReceiptV1`.
pub enum CustodyReceiptSigner<
    'a,
    D: DeviceSigner = DeviceSigningKey,
    C: CustodianSigner = CustodianSigningKey,
> {
    /// Load this installation's encrypted software `DeviceSigningKey` on demand
    /// when signing a `CustodyActor::PeerDevice` receipt.
    StoredLocalDevice,
    /// Sign a `CustodyActor::PeerDevice` receipt via an external or in-memory
    /// `DeviceSigner`.
    Device(&'a D),
    /// Sign a `CustodyActor::Custodian` receipt via an independent
    /// `CustodianSigner`.
    Custodian(&'a C),
}

impl CustodyReceiptSigner<'static, DeviceSigningKey, CustodianSigningKey> {
    pub const fn stored_local_device() -> Self {
        Self::StoredLocalDevice
    }
}

impl<'a, D: DeviceSigner> CustodyReceiptSigner<'a, D, CustodianSigningKey> {
    pub const fn device(signer: &'a D) -> Self {
        Self::Device(signer)
    }
}

impl<'a, C: CustodianSigner> CustodyReceiptSigner<'a, DeviceSigningKey, C> {
    pub const fn custodian(signer: &'a C) -> Self {
        Self::Custodian(signer)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StoredCustodyBundle {
    pub owner: UserId,
    pub destination: RecoveryTargetId,
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub backup: BackupId,
    pub bundle: EncryptedRecoveryBundleV1,
}

impl StoredCustodyBundle {
    pub fn key(
        store: &EncryptedStore<impl Repository>,
        owner: UserId,
        destination: RecoveryTargetId,
        backup: BackupId,
    ) -> Result<LocalRecordId, IntentError> {
        let mut encoder = Encoder::default();
        encoder.array(4);
        SchemaVersion.encode(&mut encoder);
        owner.encode(&mut encoder);
        destination.encode(&mut encoder);
        backup.encode(&mut encoder);
        store.record_key(CUSTODY_BUNDLE_PURPOSE, &encoder.into_bytes())
    }

    pub fn load(
        store: &EncryptedStore<impl Repository>,
        binding: &CustodyBundleBinding,
    ) -> Result<EncryptedRecoveryBundleV1, IntentError> {
        let key = Self::key(store, binding.owner, binding.destination, binding.backup)?;
        let Some((record, stored)) = store.read::<Self>(key, CUSTODY_BUNDLE_PURPOSE)? else {
            return Err(store.fail_session_state());
        };
        if stored.revision != RecordRevision::FIRST
            || record.owner != binding.owner
            || record.destination != binding.destination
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

impl WireValue for StoredCustodyBundle {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(7);
        SchemaVersion.encode(encoder);
        self.owner.encode(encoder);
        self.destination.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        self.backup.encode(encoder);
        self.bundle.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(7)?;
        SchemaVersion::decode(decoder)?;
        let record = Self {
            owner: UserId::decode(decoder)?,
            destination: RecoveryTargetId::decode(decoder)?,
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CustodyBundleBinding {
    pub owner: UserId,
    pub destination: RecoveryTargetId,
    pub profile: ProtocolProfileId,
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub backup: BackupId,
    pub bundle_object: ObjectId,
    pub body_objects: CanonicalSet<ObjectId>,
}

impl CustodyBundleBinding {
    pub fn protection_root(&self) -> ProtectionRoot {
        ProtectionRoot {
            id: RetentionRootId::for_custody_bundle(self.owner, self.destination, self.backup),
            reason: ProtectionReason::RecoveryMaterial,
            objects: self.body_objects.clone(),
        }
    }
}

impl WireValue for CustodyBundleBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(9);
        SchemaVersion.encode(encoder);
        self.owner.encode(encoder);
        self.destination.encode(encoder);
        self.profile.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        self.backup.encode(encoder);
        self.bundle_object.encode(encoder);
        self.body_objects.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(9)?;
        SchemaVersion::decode(decoder)?;
        let binding = Self {
            owner: UserId::decode(decoder)?,
            destination: RecoveryTargetId::decode(decoder)?,
            profile: ProtocolProfileId::decode(decoder)?,
            target: ResourceRef::decode(decoder)?,
            version: FileVersionId::decode(decoder)?,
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
pub(crate) enum CustodyEvent {
    ApproveService {
        approver: Subject,
        destination: RecoveryTargetId,
        spec: LocalCustodySpec,
    },
    RevokeService {
        revoker: Subject,
        destination: RecoveryTargetId,
    },
    AcceptBundle(Box<CustodyBundleBinding>),
    IssueReceipt {
        receipt: Box<SignedCustodyReceiptV1>,
    },
}

impl WireValue for CustodyEvent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::ApproveService {
                approver,
                destination,
                spec,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                approver.encode(encoder);
                destination.encode(encoder);
                spec.encode(encoder);
            }
            Self::RevokeService {
                revoker,
                destination,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                revoker.encode(encoder);
                destination.encode(encoder);
            }
            Self::AcceptBundle(binding) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                binding.encode(encoder);
            }
            Self::IssueReceipt { receipt } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                receipt.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (5, 0) => {
                let approver = Subject::decode(decoder)?;
                let destination = RecoveryTargetId::decode(decoder)?;
                let spec = LocalCustodySpec::decode(decoder)?;
                if let CustodyActor::PeerDevice(subject) = spec.actor
                    && (subject != approver || spec.owner != approver.user)
                {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::ApproveService {
                    approver,
                    destination,
                    spec,
                })
            }
            (4, 1) => Ok(Self::RevokeService {
                revoker: Subject::decode(decoder)?,
                destination: RecoveryTargetId::decode(decoder)?,
            }),
            (3, 2) => Ok(Self::AcceptBundle(Box::new(CustodyBundleBinding::decode(
                decoder,
            )?))),
            (3, 3) => Ok(Self::IssueReceipt {
                receipt: Box::new(SignedCustodyReceiptV1::decode(decoder)?),
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct StoredCustodyService {
    pub destination: RecoveryTargetId,
    pub approver: Subject,
    pub spec: LocalCustodySpec,
    pub phase: LocalCustodyPhase,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct HeldCustodyBundle {
    pub binding: CustodyBundleBinding,
    pub receipt: Option<SignedCustodyReceiptV1>,
}

type BundleKey = (UserId, RecoveryTargetId, BackupId);

/// Recomputed from authenticated session journal observations; tracks approved
/// local custody destinations and held ciphertext bundles without any Space or
/// file read capabilities.
#[derive(Default)]
pub(crate) struct CustodyIndex {
    services: BTreeMap<RecoveryTargetId, StoredCustodyService>,
    bundles: BTreeMap<BundleKey, HeldCustodyBundle>,
}

impl CustodyIndex {
    fn stored_service_active(kernel: &Kernel, service: &StoredCustodyService) -> bool {
        service.phase == LocalCustodyPhase::Approved
            && service.spec.durability.is_independent_durable()
            && kernel
                .identity(service.approver.user)
                .is_ok_and(|identity| identity.current_device(service.approver.device).is_ok())
    }

    pub fn service_status(
        &self,
        kernel: &Kernel,
        caller_user: UserId,
        destination: RecoveryTargetId,
    ) -> Option<LocalCustodyStatus> {
        let service = self.services.get(&destination)?;
        if service.approver.user != caller_user {
            return None;
        }
        Some(LocalCustodyStatus {
            destination: service.destination,
            approver: service.approver,
            spec: service.spec,
            phase: service.phase,
            active: Self::stored_service_active(kernel, service),
        })
    }

    pub fn service_statuses(
        &self,
        kernel: &Kernel,
        caller_user: UserId,
    ) -> Vec<LocalCustodyStatus> {
        self.services
            .values()
            .filter(|service| service.approver.user == caller_user)
            .map(|service| LocalCustodyStatus {
                destination: service.destination,
                approver: service.approver,
                spec: service.spec,
                phase: service.phase,
                active: Self::stored_service_active(kernel, service),
            })
            .collect()
    }

    pub fn has_conflicting_destination(
        &self,
        caller_user: UserId,
        destination: RecoveryTargetId,
    ) -> bool {
        self.services
            .get(&destination)
            .is_some_and(|service| service.approver.user != caller_user)
    }

    pub fn active_service_for_peer(
        &self,
        kernel: &Kernel,
        local: Subject,
        peer: Subject,
        destination: RecoveryTargetId,
    ) -> Option<StoredCustodyService> {
        let service = self.services.get(&destination)?;
        if !Self::stored_service_active(kernel, service) || service.spec.owner != peer.user {
            return None;
        }
        match service.spec.actor {
            CustodyActor::PeerDevice(subject) => {
                if subject != local || peer.device == local.device {
                    return None;
                }
            }
            CustodyActor::Custodian(_) => {
                if service.approver.user != local.user {
                    return None;
                }
            }
        }
        Some(*service)
    }

    pub fn bundle(
        &self,
        owner: UserId,
        destination: RecoveryTargetId,
        backup: BackupId,
    ) -> Option<&HeldCustodyBundle> {
        self.bundles.get(&(owner, destination, backup))
    }

    pub fn owner_bundles(&self, owner: UserId) -> impl Iterator<Item = &HeldCustodyBundle> + '_ {
        let start = (
            owner,
            RecoveryTargetId::from_bytes([0; 32]),
            BackupId::from_bytes([0; 32]),
        );
        let end = (
            owner,
            RecoveryTargetId::from_bytes([0xff; 32]),
            BackupId::from_bytes([0xff; 32]),
        );
        self.bundles.range(start..=end).map(|(_, held)| held)
    }

    pub fn owner_inventory(
        &self,
        owner: UserId,
        store: &EncryptedStore<impl Repository>,
    ) -> Result<CustodyBackupInventory, IntentError> {
        let mut entries = Vec::new();
        for held in self.owner_bundles(owner) {
            drop(StoredCustodyBundle::load(store, &held.binding)?);
            entries.push(CustodyBackupEntryV1 {
                destination: held.binding.destination,
                backup: held.binding.backup,
                target: held.binding.target,
                version: held.binding.version,
                bundle_object: held.binding.bundle_object,
            });
        }
        CustodyBackupInventory::new(entries).map_err(Into::into)
    }

    pub fn check_accept_bundle(
        &self,
        binding: &CustodyBundleBinding,
        kernel: &Kernel,
    ) -> Result<(), IntentError> {
        if binding.body_objects.as_slice().is_empty() {
            return Err(IntentError::InvalidCustodyOffer);
        }
        let service = self
            .services
            .get(&binding.destination)
            .ok_or(IntentError::UnknownCustodyService)?;
        if service.spec.owner != binding.owner || !Self::stored_service_active(kernel, service) {
            return Err(IntentError::InvalidCustodyService);
        }
        if self
            .bundles
            .contains_key(&(binding.owner, binding.destination, binding.backup))
        {
            return Err(IntentError::InvalidCustodyOffer);
        }
        Ok(())
    }

    pub fn record_accepted_bundle(&mut self, binding: CustodyBundleBinding) {
        let key = (binding.owner, binding.destination, binding.backup);
        self.bundles.insert(
            key,
            HeldCustodyBundle {
                binding,
                receipt: None,
            },
        );
    }

    pub fn apply_non_retention_event(
        &mut self,
        event: &CustodyEvent,
        kernel: &Kernel,
        local_store: LocalStoreId,
    ) -> Result<(), IntentError> {
        match event {
            CustodyEvent::ApproveService {
                approver,
                destination,
                spec,
            } => {
                kernel
                    .identity(approver.user)?
                    .current_device(approver.device)?;
                spec.validate_for_approver(*approver)?;
                if self.services.contains_key(destination) {
                    return Err(IntentError::CustodyServiceConflict);
                }
                self.services.insert(
                    *destination,
                    StoredCustodyService {
                        destination: *destination,
                        approver: *approver,
                        spec: *spec,
                        phase: LocalCustodyPhase::Approved,
                    },
                );
                Ok(())
            }
            CustodyEvent::RevokeService {
                revoker,
                destination,
            } => {
                kernel
                    .identity(revoker.user)?
                    .current_device(revoker.device)?;
                let service = self
                    .services
                    .get_mut(destination)
                    .ok_or(IntentError::UnknownCustodyService)?;
                if service.approver.user != revoker.user {
                    return Err(RuleError::WrongSubject.into());
                }
                if service.phase != LocalCustodyPhase::Approved {
                    return Err(IntentError::CustodyServiceConflict);
                }
                service.phase = LocalCustodyPhase::Revoked;
                Ok(())
            }
            CustodyEvent::AcceptBundle(_) => Err(IntentError::InvalidSessionState),
            CustodyEvent::IssueReceipt { receipt } => {
                verify_custody_receipt_signature(receipt)?;
                if receipt.claim.custodian_store != local_store
                    || !receipt.claim.durability.is_independent_durable()
                {
                    return Err(IntentError::InvalidCustodyReceipt);
                }
                let service = self
                    .services
                    .get(&receipt.claim.destination)
                    .ok_or(IntentError::UnknownCustodyService)?;
                if service.spec.owner != receipt.claim.owner
                    || service.spec.actor != receipt.claim.actor
                    || service.spec.durability != receipt.claim.durability
                    || !Self::stored_service_active(kernel, service)
                {
                    return Err(IntentError::InvalidCustodyService);
                }
                let held = self
                    .bundles
                    .get_mut(&(
                        receipt.claim.owner,
                        receipt.claim.destination,
                        receipt.claim.backup,
                    ))
                    .ok_or(IntentError::InvalidCustodyReceipt)?;
                if held.binding.profile != receipt.claim.profile
                    || held.binding.target != receipt.claim.target
                    || held.binding.version != receipt.claim.version
                    || held.binding.bundle_object != receipt.claim.bundle_object
                    || held.binding.body_objects != receipt.claim.body_objects
                {
                    return Err(IntentError::InvalidCustodyReceipt);
                }
                held.receipt = Some((**receipt).clone());
                Ok(())
            }
        }
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.array(self.services.len() as u64);
        for service in self.services.values() {
            encoder.array(4);
            service.destination.encode(encoder);
            service.approver.encode(encoder);
            service.spec.encode(encoder);
            service.phase.encode(encoder);
        }
        encoder.array(self.bundles.len() as u64);
        for held in self.bundles.values() {
            encoder.array(2);
            held.binding.encode(encoder);
            match &held.receipt {
                Some(receipt) => receipt.encode(encoder),
                None => encoder.null(),
            }
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let service_count = decoder.array_len()?;
        let mut services = BTreeMap::new();
        for _ in 0..service_count {
            decoder.array(4)?;
            let destination = RecoveryTargetId::decode(decoder)?;
            let approver = Subject::decode(decoder)?;
            let spec = LocalCustodySpec::decode(decoder)?;
            let phase = LocalCustodyPhase::decode(decoder)?;
            if services
                .insert(
                    destination,
                    StoredCustodyService {
                        destination,
                        approver,
                        spec,
                        phase,
                    },
                )
                .is_some()
            {
                return Err(DecodeError::InvalidValue);
            }
        }
        let bundle_count = decoder.array_len()?;
        let mut bundles = BTreeMap::new();
        for _ in 0..bundle_count {
            decoder.array(2)?;
            let binding = CustodyBundleBinding::decode(decoder)?;
            let receipt: Option<SignedCustodyReceiptV1> = decoder.optional()?;
            let key = (binding.owner, binding.destination, binding.backup);
            if bundles
                .insert(key, HeldCustodyBundle { binding, receipt })
                .is_some()
            {
                return Err(DecodeError::InvalidValue);
            }
        }
        Ok(Self { services, bundles })
    }
}
