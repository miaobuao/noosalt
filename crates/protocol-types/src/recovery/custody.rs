use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{
    BackupId, CanonicalSet, CustodianId, Ed25519Signature, FileVersionId, LocalStoreId, ObjectId,
    ProtocolProfileId, RecoveryTargetId, ResourceRef, Subject, UserId,
};

const RECEIPT_CLAIM_TAG: &[u8] = b"resource-custody-receipt-claim-v1";
const SIGNED_RECEIPT_TAG: &[u8] = b"resource-custody-receipt-v1";

/// Signer category for a custody destination. Decoding establishes neither
/// target approval, live device enrollment, nor read permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyActor {
    PeerDevice(Subject),
    Custodian(CustodianId),
}

impl WireValue for CustodyActor {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::PeerDevice(subject) => {
                encoder.unsigned(0);
                subject.encode(encoder);
            }
            Self::Custodian(custodian) => {
                encoder.unsigned(1);
                custodian.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::PeerDevice(Subject::decode(decoder)?)),
            1 => Ok(Self::Custodian(CustodianId::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Self-reported storage and failure-domain class. Evictable browser origins
/// and same-device/disk locations never count as independent durable backups.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustodyDurability {
    IndependentDurable,
    SameDeviceOrDisk,
    EphemeralBrowserOrigin,
}

impl CustodyDurability {
    pub const fn is_independent_durable(self) -> bool {
        matches!(self, Self::IndependentDurable)
    }
}

impl WireValue for CustodyDurability {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::IndependentDurable => 0,
            Self::SameDeviceOrDisk => 1,
            Self::EphemeralBrowserOrigin => 2,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::IndependentDurable),
            1 => Ok(Self::SameDeviceOrDisk),
            2 => Ok(Self::EphemeralBrowserOrigin),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Counterparty statement of durable custody over one version's sealed recovery
/// bundle and body closure. A claim is not proof of permanent retention.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CustodyReceiptClaimV1 {
    pub profile: ProtocolProfileId,
    pub destination: RecoveryTargetId,
    pub actor: CustodyActor,
    pub custodian_store: LocalStoreId,
    pub owner: UserId,
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub backup: BackupId,
    pub bundle_object: ObjectId,
    pub body_objects: CanonicalSet<ObjectId>,
    pub durability: CustodyDurability,
}

impl CustodyReceiptClaimV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.body_objects.as_slice().is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        if let CustodyActor::PeerDevice(subject) = self.actor
            && subject.user != self.owner
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for CustodyReceiptClaimV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(13);
        SchemaVersion.encode(encoder);
        encoder.bytes(RECEIPT_CLAIM_TAG);
        self.profile.encode(encoder);
        self.destination.encode(encoder);
        self.actor.encode(encoder);
        self.custodian_store.encode(encoder);
        self.owner.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        self.backup.encode(encoder);
        self.bundle_object.encode(encoder);
        self.body_objects.encode(encoder);
        self.durability.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(13)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != RECEIPT_CLAIM_TAG {
            return Err(DecodeError::UnsupportedProfile);
        }
        let claim = Self {
            profile: ProtocolProfileId::decode(decoder)?,
            destination: RecoveryTargetId::decode(decoder)?,
            actor: CustodyActor::decode(decoder)?,
            custodian_store: LocalStoreId::decode(decoder)?,
            owner: UserId::decode(decoder)?,
            target: ResourceRef::decode(decoder)?,
            version: FileVersionId::decode(decoder)?,
            backup: BackupId::decode(decoder)?,
            bundle_object: ObjectId::decode(decoder)?,
            body_objects: CanonicalSet::decode(decoder)?,
            durability: CustodyDurability::decode(decoder)?,
        };
        claim.validate()?;
        Ok(claim)
    }
}

/// Signed counterparty custody statement. Decoding verifies neither the
/// signature, approved destination status, nor actual ongoing data retention.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedCustodyReceiptV1 {
    pub claim: CustodyReceiptClaimV1,
    pub signature: Ed25519Signature,
}

impl SignedCustodyReceiptV1 {
    pub fn id(&self) -> ObjectId {
        ObjectId::for_stored_value(self)
    }
}

impl WireValue for SignedCustodyReceiptV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.bytes(SIGNED_RECEIPT_TAG);
        self.claim.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != SIGNED_RECEIPT_TAG {
            return Err(DecodeError::UnsupportedProfile);
        }
        Ok(Self {
            claim: CustodyReceiptClaimV1::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}
