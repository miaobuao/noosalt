use resource_crypto::{EntropySource, ObjectBinding, open_object, seal_object};
use resource_types::cipher::{CipherKind, CipherObjectV1};
use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::{AccessDomainId, CanonicalSet, ObjectId};
use zeroize::Zeroizing;

use super::{
    ChunkDescriptor, MAX_MANIFEST_ENTRIES, MIN_MANIFEST_ENTRIES, ManifestDescriptor, ObjectError,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestPosition {
    Root,
    Child,
}

/// Ordered relative spans. Repeated objects represent repeated file bytes;
/// only the public direct-child set is deduplicated.
pub enum ManifestNode {
    EmptyRoot,
    Leaf(Vec<ChunkDescriptor>),
    Branch(Vec<ManifestDescriptor>),
}

impl ManifestNode {
    /// Local shape and spans only, not descendant validity or availability.
    pub fn validate(
        &self,
        domain: AccessDomainId,
        position: ManifestPosition,
    ) -> Result<(), ObjectError> {
        self.summary(domain, position).map(|_| ())
    }

    pub fn storage_children(&self) -> CanonicalSet<ObjectId> {
        CanonicalSet::new(match self {
            Self::EmptyRoot => Vec::new(),
            Self::Leaf(chunks) => chunks
                .iter()
                .map(|chunk| chunk.binding().object_id)
                .collect(),
            Self::Branch(children) => children
                .iter()
                .map(|child| child.binding().object_id)
                .collect(),
        })
    }

    pub(super) fn summary(
        &self,
        domain: AccessDomainId,
        position: ManifestPosition,
    ) -> Result<(u64, u64), ObjectError> {
        let (count, root_minimum) = match self {
            Self::EmptyRoot => {
                return if position == ManifestPosition::Root {
                    Ok((0, 0))
                } else {
                    Err(ObjectError::InvalidManifest)
                };
            }
            Self::Leaf(chunks) => (chunks.len(), 1),
            Self::Branch(children) => (children.len(), 2),
        };
        let minimum = if position == ManifestPosition::Root {
            root_minimum
        } else {
            MIN_MANIFEST_ENTRIES
        };
        if !(minimum..=MAX_MANIFEST_ENTRIES).contains(&count) {
            return Err(ObjectError::InvalidOccupancy);
        }
        let mut length = 0_u64;
        match self {
            Self::EmptyRoot => unreachable!(),
            Self::Leaf(chunks) => {
                for chunk in chunks {
                    if chunk.binding().domain_id != domain {
                        return Err(ObjectError::WrongDomain);
                    }
                    length = length
                        .checked_add(chunk.binding().plaintext_length)
                        .ok_or(ObjectError::LengthOverflow)?;
                }
                Ok((0, length))
            }
            Self::Branch(children) => {
                let height = children[0]
                    .height()
                    .checked_add(1)
                    .ok_or(ObjectError::HeightOverflow)?;
                for child in children {
                    if child.binding().domain_id != domain {
                        return Err(ObjectError::WrongDomain);
                    }
                    if child.height() != height - 1 || child.content_length() == 0 {
                        return Err(ObjectError::InvalidManifest);
                    }
                    child.validate_position(ManifestPosition::Child)?;
                    length = length
                        .checked_add(child.content_length())
                        .ok_or(ObjectError::LengthOverflow)?;
                }
                Ok((height, length))
            }
        }
    }
}

impl WireValue for ManifestNode {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(if matches!(self, Self::EmptyRoot) {
            2
        } else {
            3
        });
        SchemaVersion.encode(encoder);
        match self {
            Self::EmptyRoot => encoder.unsigned(0),
            Self::Leaf(chunks) => {
                encoder.unsigned(1);
                encoder.array(chunks.len() as u64);
                for chunk in chunks {
                    chunk.encode(encoder);
                }
            }
            Self::Branch(children) => {
                encoder.unsigned(2);
                encoder.array(children.len() as u64);
                for child in children {
                    child.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (fields, decoder.unsigned()?) {
            (2, 0) => Ok(Self::EmptyRoot),
            (3, 1) => {
                let count = decoder.array_len()?;
                if !(1..=MAX_MANIFEST_ENTRIES as u64).contains(&count) {
                    return Err(DecodeError::InvalidValue);
                }
                let mut chunks = Vec::new();
                for _ in 0..count {
                    chunks.push(ChunkDescriptor::decode(decoder)?);
                }
                Ok(Self::Leaf(chunks))
            }
            (3, 2) => {
                let count = decoder.array_len()?;
                if !(2..=MAX_MANIFEST_ENTRIES as u64).contains(&count) {
                    return Err(DecodeError::InvalidValue);
                }
                let mut children = Vec::new();
                for _ in 0..count {
                    children.push(ManifestDescriptor::decode(decoder)?);
                }
                Ok(Self::Branch(children))
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

pub struct SealedManifest {
    pub object: CipherObjectV1,
    pub descriptor: ManifestDescriptor,
}

/// An isolated node proposal, not an object publication or storage receipt.
pub struct PendingManifest {
    pub(super) node: ManifestNode,
    pub(super) position: ManifestPosition,
}

impl PendingManifest {
    pub fn node(&self) -> &ManifestNode {
        &self.node
    }

    pub fn position(&self) -> ManifestPosition {
        self.position
    }

    pub(super) fn check_sealed(
        &self,
        domain: AccessDomainId,
        sealed: &SealedManifest,
    ) -> Result<(), ObjectError> {
        if sealed.descriptor.binding().domain_id != domain {
            return Err(ObjectError::WrongDomain);
        }
        let opened = open_manifest(&sealed.object, &sealed.descriptor, self.position)?;
        let expected = Zeroizing::new(self.node.to_canonical_bytes());
        let actual = Zeroizing::new(opened.node().to_canonical_bytes());
        if *expected != *actual {
            return Err(ObjectError::PreparationMismatch);
        }
        Ok(())
    }
}

/// One node's authenticated structure, not its descendants or availability.
pub struct ValidatedManifestNode {
    node: ManifestNode,
}

impl ValidatedManifestNode {
    pub fn node(&self) -> &ManifestNode {
        &self.node
    }

    pub(super) fn into_node(self) -> ManifestNode {
        self.node
    }
}

pub fn seal_manifest(
    domain: AccessDomainId,
    node: &ManifestNode,
    position: ManifestPosition,
    entropy: &mut impl EntropySource,
) -> Result<SealedManifest, ObjectError> {
    let (height, content_length) = node.summary(domain, position)?;
    let plaintext = Zeroizing::new(node.to_canonical_bytes());
    let sealed = seal_object(
        domain,
        CipherKind::ManifestBranch,
        node.storage_children(),
        &plaintext,
        entropy,
    )?;
    let binding = ObjectBinding {
        object_id: sealed.object.id(),
        domain_id: domain,
        kind: CipherKind::ManifestBranch,
        plaintext_length: sealed.object.header.plaintext_length,
    };
    Ok(SealedManifest {
        object: sealed.object,
        descriptor: ManifestDescriptor::new(binding, sealed.key, height, content_length)?,
    })
}

pub fn open_manifest(
    object: &CipherObjectV1,
    descriptor: &ManifestDescriptor,
    position: ManifestPosition,
) -> Result<ValidatedManifestNode, ObjectError> {
    let plaintext = open_object(object, descriptor.binding(), descriptor.key())?;
    let node = ManifestNode::from_canonical_bytes(plaintext.as_bytes())?;
    let summary = node.summary(descriptor.binding().domain_id, position)?;
    if summary != (descriptor.height(), descriptor.content_length()) {
        return Err(ObjectError::InvalidDescriptor);
    }
    if node.storage_children() != object.header.storage_children {
        return Err(ObjectError::ChildrenMismatch);
    }
    Ok(ValidatedManifestNode { node })
}
