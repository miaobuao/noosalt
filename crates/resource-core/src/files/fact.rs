use resource_crypto::{
    DeviceSigner, DeviceSigningPurpose, SigningDomain, verify_ed25519_signature,
};
use resource_types::codec::{Encoder, SchemaVersion, WireValue};
use resource_types::{
    AccessDomainId, CanonicalSet, DomainControlId, Ed25519Signature, FactId, ObjectId,
    ProtocolProfileId, ResourceId, ResourceKind,
};

use crate::control::ModelValue;
use crate::{DeviceRef, RuleError};

use super::DirectoryChange;

/// Opaque file-root metadata, never plaintext file bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVersion {
    pub root: ObjectId,
    pub length: u64,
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

impl ModelValue for ResourceMetadata {
    fn encode_model(&self, encoder: &mut Encoder) {
        match self {
            Self::File(file) => {
                encoder.array(4);
                self.kind().encode(encoder);
                file.root.encode(encoder);
                encoder.unsigned(file.length);
                match file.adopted_from {
                    Some(id) => id.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::Directory(change) => {
                encoder.array(2);
                self.kind().encode(encoder);
                change.encode_model(encoder);
            }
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

impl ModelValue for ResourceFact {
    fn encode_model(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.resource.encode(encoder);
        self.profile.encode(encoder);
        self.author.encode_model(encoder);
        self.policy.encode(encoder);
        self.parents.encode(encoder);
        self.metadata.encode_model(encoder);
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedResourceFact {
    pub body: ResourceFact,
    pub signature: Ed25519Signature,
}

impl SignedResourceFact {
    pub fn sign(body: ResourceFact, signer: &impl DeviceSigner) -> Result<Self, RuleError> {
        if body.author.subject.device != signer.device_id() {
            return Err(RuleError::WrongSubject);
        }
        let signature =
            signer.sign_device(DeviceSigningPurpose::ContentFact, &body.model_bytes())?;
        Ok(Self { body, signature })
    }

    pub fn id(&self) -> FactId {
        let mut encoder = Encoder::default();
        encoder.array(2);
        self.body.encode_model(&mut encoder);
        self.signature.encode(&mut encoder);
        FactId::from_object_id(ObjectId::for_stored_object(&encoder.into_bytes()))
    }

    pub(crate) fn verify_signature(&self) -> Result<(), RuleError> {
        verify_ed25519_signature(
            self.body.author.subject.device.as_bytes(),
            SigningDomain::ContentFact,
            &self.body.model_bytes(),
            &self.signature,
        )?;
        Ok(())
    }
}
