use std::collections::BTreeSet;

use resource_core::repository::{ObjectRepository, RepositoryError};
use resource_core::{
    OpenedFileRecoveryBundle, RecoveryBundleBodyCheck, Subject, VerifiedRecoveryBundleBody,
};
use resource_identity::RecoveryPhrase;
use resource_types::recovery::{
    EncryptedRecoveryBundleV1, RecoveryEnvelopeContextV1, SignedCustodyReceiptV1,
};
use resource_types::replication::{
    CustodyBackupEntryV1, CustodyOfferV1, RecoveryCustodyRequest, RecoveryCustodyResponse,
    ReplicaCustodyRequest, ReplicaCustodyScope,
};
use resource_types::{
    BackupId, CanonicalSet, FileVersionId, IdentityProfileId, ObjectId, ProtocolProfileId,
    RecoveryTargetId, ResourceRef,
};

use crate::{IntentError, open_file_recovery_bundle_with_phrase};

/// Bounded single-flight upload round for one version's sealed recovery bundle
/// and body closure to one approved recovery destination.
pub struct ReplicaCustodyUploadRound {
    pub(crate) owner: Subject,
    pub(crate) scope: ReplicaCustodyScope,
    pub(crate) target: ResourceRef,
    pub(crate) version: FileVersionId,
    pub(crate) offer: Option<CustodyOfferV1>,
    pub(crate) expected_objects: CanonicalSet<ObjectId>,
    pub(crate) pending_object: Option<ObjectId>,
    pub(crate) supplied_objects: BTreeSet<ObjectId>,
    pub(crate) completed_receipt: Option<SignedCustodyReceiptV1>,
}

impl ReplicaCustodyUploadRound {
    pub fn scope(&self) -> ReplicaCustodyScope {
        self.scope
    }

    pub fn target(&self) -> ResourceRef {
        self.target
    }

    pub fn version(&self) -> FileVersionId {
        self.version
    }

    pub fn completed_receipt(&self) -> Option<&SignedCustodyReceiptV1> {
        self.completed_receipt.as_ref()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaCustodyUploadStep {
    Request(ReplicaCustodyRequest),
    Complete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaCustodyUploadInput {
    NeedBodyObject(ObjectId),
    ReceiptRecorded,
    Unavailable,
}

/// Offline-verified cold body-object intake bound to an already opened
/// `OpenedFileRecoveryBundle`.
pub struct ColdCustodyBodyRound<'a> {
    destination: RecoveryTargetId,
    backup: BackupId,
    check: RecoveryBundleBodyCheck<'a>,
    pending_object: Option<ObjectId>,
    supplied_objects: BTreeSet<ObjectId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ColdCustodyBodyStep {
    Request(RecoveryCustodyRequest),
    Complete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ColdCustodyBodyInput {
    Verified(ObjectId),
    Unavailable(ObjectId),
}

/// Open and verify a held `EncryptedRecoveryBundleV1` against a root
/// `RecoveryPhrase` and expected `CustodyBackupEntryV1` without a live kernel
/// or registered device.
pub fn open_cold_custody_bundle(
    phrase: &RecoveryPhrase,
    identity_profile: IdentityProfileId,
    protocol_profile: ProtocolProfileId,
    user: resource_types::UserId,
    entry: &CustodyBackupEntryV1,
    bundle: &EncryptedRecoveryBundleV1,
) -> Result<OpenedFileRecoveryBundle, IntentError> {
    bundle.validate()?;
    if bundle.id() != entry.bundle_object {
        return Err(IntentError::InvalidCustodyRecovery);
    }
    let context = RecoveryEnvelopeContextV1 {
        user,
        backup: entry.backup,
        profile: protocol_profile,
    };
    let opened = open_file_recovery_bundle_with_phrase(phrase, identity_profile, &context, bundle)?;
    if opened.target() != entry.target
        || FileVersionId::from_fact_id(opened.version()) != entry.version
    {
        return Err(IntentError::InvalidCustodyRecovery);
    }
    Ok(opened)
}

impl<'a> ColdCustodyBodyRound<'a> {
    pub fn new(
        destination: RecoveryTargetId,
        backup: BackupId,
        opened: &'a OpenedFileRecoveryBundle,
    ) -> Result<Self, IntentError> {
        Ok(Self {
            destination,
            backup,
            check: opened.open_body_check()?,
            pending_object: None,
            supplied_objects: BTreeSet::new(),
        })
    }

    pub fn next_step(&mut self) -> Result<ColdCustodyBodyStep, IntentError> {
        if let Some(binding) = self.check.next_object()? {
            self.pending_object = Some(binding.object_id);
            Ok(ColdCustodyBodyStep::Request(
                RecoveryCustodyRequest::BodyObject {
                    destination: self.destination,
                    backup: self.backup,
                    object: binding.object_id,
                },
            ))
        } else {
            self.pending_object = None;
            Ok(ColdCustodyBodyStep::Complete)
        }
    }

    /// Authenticate the returned `CipherObjectV1` against the opened bundle's
    /// root/manifest descriptors BEFORE publishing it into `objects`.
    pub fn supply_response(
        &mut self,
        objects: &mut impl ObjectRepository,
        response: RecoveryCustodyResponse,
    ) -> Result<ColdCustodyBodyInput, IntentError> {
        let expected = self
            .pending_object
            .ok_or(IntentError::InvalidCustodyRecovery)?;
        match response {
            RecoveryCustodyResponse::Unavailable => Ok(ColdCustodyBodyInput::Unavailable(expected)),
            RecoveryCustodyResponse::BodyObject(cipher) => {
                if cipher.id() != expected || self.supplied_objects.contains(&expected) {
                    return Err(IntentError::InvalidCustodyRecovery);
                }
                let verified_id = self.check.supply(&cipher)?;
                if verified_id != expected {
                    return Err(IntentError::InvalidCustodyRecovery);
                }
                objects.recover()?;
                if objects.publish(&cipher)? != expected {
                    return Err(RepositoryError::Corrupt.into());
                }
                self.supplied_objects.insert(expected);
                self.pending_object = None;
                Ok(ColdCustodyBodyInput::Verified(expected))
            }
            RecoveryCustodyResponse::Inventory(_) | RecoveryCustodyResponse::Bundle(_) => {
                Err(IntentError::InvalidCustodyRecovery)
            }
        }
    }

    pub fn finish(self) -> Result<VerifiedRecoveryBundleBody, IntentError> {
        Ok(self.check.finish()?)
    }
}
