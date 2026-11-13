use resource_crypto::{
    DeviceSigner, DeviceSigningPurpose, SigningDomain, verify_ed25519_signature,
};
use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::{
    AccessDomainId, CanonicalSet, DomainControlId, Ed25519Signature, FactId, ObjectId,
    ProtocolProfileId, ResourceId, ResourceKind,
};
use zeroize::Zeroizing;

use crate::{DeviceRef, RuleError};

use super::{DirectoryChange, FileContentRef};

/// Private file-root metadata. Its descriptor includes a DEK and must be encrypted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVersion {
    pub content: FileContentRef,
    /// Audit reference only; never a substitute for a legal causal dependency.
    pub adopted_from: Option<FactId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResourceMetadata {
    File(FileVersion),
    Directory(DirectoryChange),
}

impl ResourceMetadata {
    pub fn kind(&self) -> ResourceKind {
        match self {
            Self::File(_) => ResourceKind::File,
            Self::Directory(_) => ResourceKind::Directory,
        }
    }
}

impl WireValue for ResourceMetadata {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::File(file) => {
                encoder.array(3);
                self.kind().encode(encoder);
                file.content.encode(encoder);
                match file.adopted_from {
                    Some(id) => id.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::Directory(change) => {
                encoder.array(2);
                self.kind().encode(encoder);
                change.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, ResourceKind::decode(decoder)?) {
            (3, ResourceKind::File) => Ok(Self::File(FileVersion {
                content: FileContentRef::decode(decoder)?,
                adopted_from: decoder.optional()?,
            })),
            (2, ResourceKind::Directory) => Ok(Self::Directory(DirectoryChange::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResourceFact {
    pub domain: AccessDomainId,
    pub resource: ResourceId,
    pub profile: ProtocolProfileId,
    pub author: DeviceRef,
    pub policy: DomainControlId,
    /// Observed causal bases in this resource. Linear display never rewrites
    /// this set or creates dependencies between adjacent file versions.
    pub parents: CanonicalSet<FactId>,
    pub metadata: ResourceMetadata,
}

impl ResourceFact {
    pub fn is_genesis(&self) -> bool {
        self.parents.as_slice().is_empty()
    }
}

impl WireValue for ResourceFact {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.resource.encode(encoder);
        self.profile.encode(encoder);
        self.author.encode(encoder);
        self.policy.encode(encoder);
        self.parents.encode(encoder);
        self.metadata.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            resource: ResourceId::decode(decoder)?,
            profile: ProtocolProfileId::decode(decoder)?,
            author: DeviceRef::decode(decoder)?,
            policy: DomainControlId::decode(decoder)?,
            parents: CanonicalSet::decode(decoder)?,
            metadata: ResourceMetadata::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
/// Private signed metadata in the deterministic model, not an encrypted wire
/// envelope. Its canonical bytes require encryption before storage or relay use.
pub struct SignedResourceFact {
    pub body: ResourceFact,
    pub signature: Ed25519Signature,
}

impl SignedResourceFact {
    pub fn sign(body: ResourceFact, signer: &impl DeviceSigner) -> Result<Self, RuleError> {
        if body.author.subject.device != signer.device_id() {
            return Err(RuleError::WrongSubject);
        }
        let bytes = Zeroizing::new(body.to_canonical_bytes());
        let signature = signer.sign_device(DeviceSigningPurpose::ContentFact, &bytes)?;
        Ok(Self { body, signature })
    }

    pub fn id(&self) -> FactId {
        let bytes = Zeroizing::new(self.to_canonical_bytes());
        FactId::from_object_id(ObjectId::for_stored_object(&bytes))
    }

    pub(crate) fn verify_signature(&self) -> Result<(), RuleError> {
        let bytes = Zeroizing::new(self.body.to_canonical_bytes());
        verify_ed25519_signature(
            self.body.author.subject.device.as_bytes(),
            SigningDomain::ContentFact,
            &bytes,
            &self.signature,
        )?;
        Ok(())
    }
}

/// Decoding establishes only canonical structure, never signature validity,
/// authorization, legal ancestry, body availability or durable storage.
impl WireValue for SignedResourceFact {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.body.encode(encoder);
        self.signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            body: ResourceFact::decode(decoder)?,
            signature: Ed25519Signature::decode(decoder)?,
        })
    }
}
