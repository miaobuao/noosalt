use crate::cipher::CipherObjectV1;
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::recovery::{EncryptedRecoveryBundleV1, SignedCustodyReceiptV1};
use crate::{
    BackupId, CanonicalSet, FileVersionId, ObjectId, ProtocolProfileId, RecoveryTargetId,
    ResourceRef, UserId,
};

use super::ReplicaCustodyScope;

const OFFER_TAG: &[u8] = b"resource-custody-offer-v1";

/// Candidate custody upload for one version's sealed recovery bundle and body
/// closure. Decoding proves neither bundle authorship, closure completeness,
/// nor custody approval.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CustodyOfferV1 {
    pub profile: ProtocolProfileId,
    pub destination: RecoveryTargetId,
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub backup: BackupId,
    pub bundle: EncryptedRecoveryBundleV1,
    pub body_objects: CanonicalSet<ObjectId>,
}

impl CustodyOfferV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        self.bundle.validate()?;
        if self.bundle.context.profile != self.profile
            || self.bundle.context.backup != self.backup
            || self.body_objects.as_slice().is_empty()
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for CustodyOfferV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(9);
        SchemaVersion.encode(encoder);
        encoder.bytes(OFFER_TAG);
        self.profile.encode(encoder);
        self.destination.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        self.backup.encode(encoder);
        self.bundle.encode(encoder);
        self.body_objects.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(9)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != OFFER_TAG {
            return Err(DecodeError::UnsupportedProfile);
        }
        let offer = Self {
            profile: ProtocolProfileId::decode(decoder)?,
            destination: RecoveryTargetId::decode(decoder)?,
            target: ResourceRef::decode(decoder)?,
            version: FileVersionId::decode(decoder)?,
            backup: BackupId::decode(decoder)?,
            bundle: EncryptedRecoveryBundleV1::decode(decoder)?,
            body_objects: CanonicalSet::decode(decoder)?,
        };
        offer.validate()?;
        Ok(offer)
    }
}

/// Single-flight commands on one custody stream already bound to a fixed
/// `(destination, backup)` scope. Decoding grants neither write quota nor read
/// authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaCustodyRequest {
    Offer(Box<CustodyOfferV1>),
    SupplyBodyObject(Box<CipherObjectV1>),
    CheckBundle,
    CheckBodyObject(ObjectId),
}

impl WireValue for ReplicaCustodyRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Offer(offer) => {
                encoder.unsigned(0);
                offer.encode(encoder);
            }
            Self::SupplyBodyObject(object) => {
                encoder.unsigned(1);
                object.encode(encoder);
            }
            Self::CheckBundle => {
                encoder.unsigned(2);
                encoder.null();
            }
            Self::CheckBodyObject(id) => {
                encoder.unsigned(3);
                id.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Offer(Box::new(CustodyOfferV1::decode(decoder)?))),
            1 => Ok(Self::SupplyBodyObject(Box::new(CipherObjectV1::decode(
                decoder,
            )?))),
            2 => {
                decoder.null()?;
                Ok(Self::CheckBundle)
            }
            3 => Ok(Self::CheckBodyObject(ObjectId::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Original ciphertext, missing-object prompt, or signed custody receipt.
/// Decoding verifies neither signatures, object hashes, nor ongoing retention.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplicaCustodyResponse {
    NeedBodyObject(ObjectId),
    Receipt(Box<SignedCustodyReceiptV1>),
    Bundle(Box<EncryptedRecoveryBundleV1>),
    BodyObject(Box<CipherObjectV1>),
    Unavailable,
}

impl ReplicaCustodyResponse {
    pub fn matches_request(
        &self,
        request: &ReplicaCustodyRequest,
        scope: ReplicaCustodyScope,
        owner: UserId,
    ) -> bool {
        match (request, self) {
            (
                ReplicaCustodyRequest::Offer(_) | ReplicaCustodyRequest::SupplyBodyObject(_),
                Self::NeedBodyObject(_) | Self::Unavailable,
            ) => true,
            (
                ReplicaCustodyRequest::Offer(_) | ReplicaCustodyRequest::SupplyBodyObject(_),
                Self::Receipt(receipt),
            ) => {
                receipt.claim.destination == scope.destination
                    && receipt.claim.backup == scope.backup
                    && receipt.claim.owner == owner
            }
            (ReplicaCustodyRequest::CheckBundle, Self::Bundle(bundle)) => {
                bundle.context.backup == scope.backup && bundle.context.user == owner
            }
            (ReplicaCustodyRequest::CheckBundle, Self::Unavailable) => true,
            (ReplicaCustodyRequest::CheckBodyObject(expected), Self::BodyObject(object)) => {
                object.id() == *expected
            }
            (ReplicaCustodyRequest::CheckBodyObject(_), Self::Unavailable) => true,
            _ => false,
        }
    }
}

impl WireValue for ReplicaCustodyResponse {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::NeedBodyObject(id) => {
                encoder.unsigned(0);
                id.encode(encoder);
            }
            Self::Receipt(receipt) => {
                encoder.unsigned(1);
                receipt.encode(encoder);
            }
            Self::Bundle(bundle) => {
                encoder.unsigned(2);
                bundle.encode(encoder);
            }
            Self::BodyObject(object) => {
                encoder.unsigned(3);
                object.encode(encoder);
            }
            Self::Unavailable => {
                encoder.unsigned(4);
                encoder.null();
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::NeedBodyObject(ObjectId::decode(decoder)?)),
            1 => Ok(Self::Receipt(Box::new(SignedCustodyReceiptV1::decode(
                decoder,
            )?))),
            2 => Ok(Self::Bundle(Box::new(EncryptedRecoveryBundleV1::decode(
                decoder,
            )?))),
            3 => Ok(Self::BodyObject(Box::new(CipherObjectV1::decode(decoder)?))),
            4 => {
                decoder.null()?;
                Ok(Self::Unavailable)
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// One held ciphertext custody bundle summarized for cold root-key recovery.
/// Decoding proves neither signature validity nor body-closure completeness.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CustodyBackupEntryV1 {
    pub destination: RecoveryTargetId,
    pub backup: BackupId,
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub bundle_object: ObjectId,
}

impl WireValue for CustodyBackupEntryV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.destination.encode(encoder);
        self.backup.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        self.bundle_object.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            destination: RecoveryTargetId::decode(decoder)?,
            backup: BackupId::decode(decoder)?,
            target: ResourceRef::decode(decoder)?,
            version: FileVersionId::decode(decoder)?,
            bundle_object: ObjectId::decode(decoder)?,
        })
    }
}

/// Canonical inventory of held custody bundles keyed by `(destination, backup)`
/// in strictly ascending byte order so every inventory encoding is unique.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CustodyBackupInventory(Vec<CustodyBackupEntryV1>);

impl CustodyBackupInventory {
    pub fn new(
        entries: impl IntoIterator<Item = CustodyBackupEntryV1>,
    ) -> Result<Self, DecodeError> {
        let mut entries: Vec<_> = entries.into_iter().collect();
        entries.sort_by_key(|entry| (entry.destination, entry.backup));
        if entries.windows(2).any(|pair| {
            (pair[0].destination, pair[0].backup) == (pair[1].destination, pair[1].backup)
        }) {
            return Err(DecodeError::NonCanonical);
        }
        Ok(Self(entries))
    }

    pub fn as_slice(&self) -> &[CustodyBackupEntryV1] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }
}

impl WireValue for CustodyBackupInventory {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(self.0.len() as u64);
        for entry in &self.0 {
            entry.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let count = decoder.array_len()?;
        if count > decoder.remaining_len() as u64 {
            return Err(DecodeError::Truncated);
        }
        let mut entries = Vec::new();
        let mut previous: Option<(RecoveryTargetId, BackupId)> = None;
        for _ in 0..count {
            let entry = CustodyBackupEntryV1::decode(decoder)?;
            let key = (entry.destination, entry.backup);
            if previous.is_some_and(|prev| key <= prev) {
                return Err(DecodeError::NonCanonical);
            }
            previous = Some(key);
            entries.push(entry);
        }
        Ok(Self(entries))
    }
}

/// Cold recovery commands scoped to the root-authenticated user's own held
/// custody bundles. Decoding authenticates neither a session nor a custodian.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryCustodyRequest {
    Inventory,
    Bundle {
        destination: RecoveryTargetId,
        backup: BackupId,
    },
    BodyObject {
        destination: RecoveryTargetId,
        backup: BackupId,
        object: ObjectId,
    },
}

impl RecoveryCustodyRequest {
    pub const MAX_ENCODED_LEN: usize = 105;
}

impl WireValue for RecoveryCustodyRequest {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Inventory => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::Bundle {
                destination,
                backup,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                destination.encode(encoder);
                backup.encode(encoder);
            }
            Self::BodyObject {
                destination,
                backup,
                object,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                destination.encode(encoder);
                backup.encode(encoder);
                object.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (fields, decoder.unsigned()?) {
            (2, 0) => Ok(Self::Inventory),
            (4, 1) => Ok(Self::Bundle {
                destination: RecoveryTargetId::decode(decoder)?,
                backup: BackupId::decode(decoder)?,
            }),
            (5, 2) => Ok(Self::BodyObject {
                destination: RecoveryTargetId::decode(decoder)?,
                backup: BackupId::decode(decoder)?,
                object: ObjectId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Ciphertext custody inventory or payloads returned over a root-authenticated
/// recovery session. Decoding verifies neither proofs, keys, nor completeness.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryCustodyResponse {
    Inventory(CustodyBackupInventory),
    Bundle(Box<EncryptedRecoveryBundleV1>),
    BodyObject(Box<CipherObjectV1>),
    Unavailable,
}

impl RecoveryCustodyResponse {
    pub fn matches_request(&self, request: &RecoveryCustodyRequest, expected_user: UserId) -> bool {
        match (request, self) {
            (RecoveryCustodyRequest::Inventory, Self::Inventory(_)) => true,
            (RecoveryCustodyRequest::Bundle { backup, .. }, Self::Bundle(bundle)) => {
                bundle.context.user == expected_user && bundle.context.backup == *backup
            }
            (RecoveryCustodyRequest::Bundle { .. }, Self::Unavailable) => true,
            (RecoveryCustodyRequest::BodyObject { object, .. }, Self::BodyObject(cipher)) => {
                cipher.id() == *object
            }
            (RecoveryCustodyRequest::BodyObject { .. }, Self::Unavailable) => true,
            _ => false,
        }
    }
}

impl WireValue for RecoveryCustodyResponse {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::Inventory(inventory) => {
                encoder.unsigned(0);
                inventory.encode(encoder);
            }
            Self::Bundle(bundle) => {
                encoder.unsigned(1);
                bundle.encode(encoder);
            }
            Self::BodyObject(object) => {
                encoder.unsigned(2);
                object.encode(encoder);
            }
            Self::Unavailable => {
                encoder.unsigned(3);
                encoder.null();
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::Inventory(CustodyBackupInventory::decode(decoder)?)),
            1 => Ok(Self::Bundle(Box::new(EncryptedRecoveryBundleV1::decode(
                decoder,
            )?))),
            2 => Ok(Self::BodyObject(Box::new(CipherObjectV1::decode(decoder)?))),
            3 => {
                decoder.null()?;
                Ok(Self::Unavailable)
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
