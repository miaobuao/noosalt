use protocol_types::cipher::{CipherHeaderV1, CipherObjectV1};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{CanonicalSet, ObjectId, RetentionRootId};

use super::{ProtectionReason, ProtectionRoot, Retention, RetentionError};

/// Public storage index data, not a body-key descriptor or decryption proof.
/// New entries originate in validated bytes; decoding is for local recovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectDescriptor {
    pub(super) id: ObjectId,
    pub(super) header: CipherHeaderV1,
}

impl ObjectDescriptor {
    pub fn of(object: &CipherObjectV1) -> Result<Self, RetentionError> {
        object
            .validate()
            .map_err(|_| RetentionError::InvalidObject)?;
        Ok(Self {
            id: object.id(),
            header: object.header.clone(),
        })
    }

    pub fn id(&self) -> ObjectId {
        self.id
    }
}

impl WireValue for ObjectDescriptor {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.id.encode(encoder);
        self.header.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let id = ObjectId::decode(decoder)?;
        let header = CipherHeaderV1::decode(decoder)?;
        header.validate()?;
        Ok(Self { id, header })
    }
}

impl WireValue for ProtectionReason {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::UnfinishedOperation => 0,
            Self::LocalOriginal => 1,
            Self::RetainedHistory => 2,
            Self::OfflineAvailability => 3,
            Self::RecoveryMaterial => 4,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::UnfinishedOperation),
            1 => Ok(Self::LocalOriginal),
            2 => Ok(Self::RetainedHistory),
            3 => Ok(Self::OfflineAvailability),
            4 => Ok(Self::RecoveryMaterial),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl WireValue for ProtectionRoot {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.id.encode(encoder);
        self.reason.encode(encoder);
        self.objects.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            id: RetentionRootId::decode(decoder)?,
            reason: ProtectionReason::decode(decoder)?,
            objects: CanonicalSet::decode(decoder)?,
        })
    }
}

/// Persist original transitions, not leases, prepared plans or deletion
/// tickets. Replay always rebuilds reference accounting and fresh instances.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RetentionTransition {
    Protect(ProtectionRoot),
    Extend {
        root: RetentionRootId,
        objects: CanonicalSet<ObjectId>,
    },
    CompleteOperation(RetentionRootId),
    RecordObject(ObjectDescriptor),
    BeginCollection(CanonicalSet<ObjectId>),
    FinishDeletion(ObjectId),
    FinishDeletionBatch(CanonicalSet<ObjectId>),
}

impl RetentionTransition {
    pub fn apply(&self, retention: &mut Retention) -> Result<(), RetentionError> {
        match self {
            Self::Protect(root) => retention.protect(root.clone()),
            Self::Extend { root, objects } => retention.extend(*root, objects),
            Self::CompleteOperation(root) => retention.complete_operation(*root),
            Self::RecordObject(object) => retention.record_descriptor(object).map(|_| ()),
            Self::BeginCollection(objects) => {
                let plan = retention.evaluate(objects)?;
                // The durable event contains exactly the selected objects,
                // never a request to silently skip newly protected members.
                if plan.objects().ne(objects.as_slice().iter().copied()) {
                    return Err(RetentionError::StalePlan);
                }
                retention.begin_collection(plan).map(|_| ())
            }
            Self::FinishDeletion(object) => {
                let ticket = retention.resume_deletion(*object)?;
                retention.finish_deletion(ticket)
            }
            Self::FinishDeletionBatch(objects) => {
                let mut tickets = Vec::with_capacity(objects.as_slice().len());
                for &object in objects.as_slice() {
                    tickets.push(retention.resume_deletion(object)?);
                }
                retention.finish_deletions(tickets)
            }
        }
    }
}

impl WireValue for RetentionTransition {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(if matches!(self, Self::Extend { .. }) {
            3
        } else {
            2
        });
        match self {
            Self::Protect(root) => {
                encoder.unsigned(0);
                root.encode(encoder);
            }
            Self::Extend { root, objects } => {
                encoder.unsigned(1);
                root.encode(encoder);
                objects.encode(encoder);
            }
            Self::CompleteOperation(root) => {
                encoder.unsigned(2);
                root.encode(encoder);
            }
            Self::RecordObject(object) => {
                encoder.unsigned(3);
                object.encode(encoder);
            }
            Self::BeginCollection(objects) => {
                encoder.unsigned(4);
                objects.encode(encoder);
            }
            Self::FinishDeletion(object) => {
                encoder.unsigned(5);
                object.encode(encoder);
            }
            Self::FinishDeletionBatch(objects) => {
                encoder.unsigned(6);
                objects.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, decoder.unsigned()?) {
            (2, 0) => Ok(Self::Protect(ProtectionRoot::decode(decoder)?)),
            (3, 1) => Ok(Self::Extend {
                root: RetentionRootId::decode(decoder)?,
                objects: CanonicalSet::decode(decoder)?,
            }),
            (2, 2) => Ok(Self::CompleteOperation(RetentionRootId::decode(decoder)?)),
            (2, 3) => Ok(Self::RecordObject(ObjectDescriptor::decode(decoder)?)),
            (2, 4) => {
                let objects: CanonicalSet<ObjectId> = CanonicalSet::decode(decoder)?;
                if objects.as_slice().is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::BeginCollection(objects))
            }
            (2, 5) => Ok(Self::FinishDeletion(ObjectId::decode(decoder)?)),
            (2, 6) => {
                let objects: CanonicalSet<ObjectId> = CanonicalSet::decode(decoder)?;
                if objects.as_slice().is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::FinishDeletionBatch(objects))
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}
