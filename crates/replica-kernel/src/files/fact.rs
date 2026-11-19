use std::{fmt, sync::Arc};

use protocol_crypto::{
    DeviceSigner, EntropySource, PhaseSecret, open_signed_fact_metadata, seal_fact_metadata,
    sign_fact_envelope, verify_fact_envelope,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, FactId, ProtocolProfileId, ResourceId,
    ResourceKind,
};
use zeroize::Zeroizing;

use protocol_types::envelope::SecretPurpose;
use protocol_types::fact::FactContextV1;
pub use protocol_types::fact::SignedFactEnvelopeV1 as SignedResourceFact;

use crate::keys::PhaseSecretBinding;
use crate::{DeviceRef, RuleError};

use super::{DirectoryChange, FileContentRef};

#[cfg(test)]
#[path = "fact/test_support.rs"]
pub(super) mod test_support;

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
    pub fn context(&self) -> FactContextV1 {
        FactContextV1 {
            domain: self.domain,
            resource: self.resource,
            profile: self.profile,
            author: self.author,
            policy: self.policy,
            parents: self.parents.clone(),
            kind: self.metadata.kind(),
        }
    }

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

/// An immutable private view of one authenticated original. It proves neither
/// legal metadata, current authority nor durable storage. Decoding the original
/// cannot recreate this view without the exact authenticated phase material.
///
/// ```compile_fail
/// use replica_kernel::files::OpenedResourceFact;
/// use protocol_types::codec::WireValue;
/// let _ = OpenedResourceFact::from_canonical_bytes(&[]);
/// ```
#[derive(Clone, Eq, PartialEq)]
pub struct OpenedResourceFact {
    body: ResourceFact,
    source: PhaseSecretBinding,
    original: Arc<SignedResourceFact>,
    id: FactId,
}

impl fmt::Debug for OpenedResourceFact {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OpenedResourceFact")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl OpenedResourceFact {
    pub fn body(&self) -> &ResourceFact {
        &self.body
    }
    pub fn original(&self) -> &SignedResourceFact {
        &self.original
    }
    pub fn id(&self) -> FactId {
        self.id
    }
    pub(crate) fn source(&self) -> &PhaseSecretBinding {
        &self.source
    }

    pub fn seal(
        body: ResourceFact,
        source: &PhaseSecretBinding,
        secret: &PhaseSecret,
        signer: &impl DeviceSigner,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, RuleError> {
        if body.author.subject.device != signer.device_id() {
            return Err(RuleError::WrongSubject);
        }
        let context = body.context();
        Self::check_material(&context, source, secret)?;
        let plaintext = Zeroizing::new(body.metadata.to_canonical_bytes());
        let encrypted = seal_fact_metadata(secret, context, &plaintext, entropy)?;
        let original = sign_fact_envelope(encrypted, signer)?;
        verify_fact_envelope(&original)?;
        Ok(Self {
            id: original.id(),
            body,
            source: source.clone(),
            original: Arc::new(original),
        })
    }

    pub fn open(
        original: SignedResourceFact,
        source: &PhaseSecretBinding,
        secret: &PhaseSecret,
    ) -> Result<Self, RuleError> {
        let context = &original.encrypted.header.context;
        Self::check_material(context, source, secret)?;
        let plaintext = open_signed_fact_metadata(secret, &original)?;
        let metadata = ResourceMetadata::from_canonical_bytes(plaintext.as_bytes())
            .map_err(|_| RuleError::InvalidResourceMetadata)?;
        if metadata.kind() != context.kind {
            return Err(RuleError::WrongResourceKind);
        }
        let body = ResourceFact {
            domain: context.domain,
            resource: context.resource,
            profile: context.profile,
            author: context.author,
            policy: context.policy,
            parents: context.parents.clone(),
            metadata,
        };
        Ok(Self {
            id: original.id(),
            body,
            source: source.clone(),
            original: Arc::new(original),
        })
    }

    fn check_material(
        context: &FactContextV1,
        source: &PhaseSecretBinding,
        secret: &PhaseSecret,
    ) -> Result<(), RuleError> {
        if source.context.domain != context.domain
            || source.context.profile != context.profile
            || source.context.purpose != SecretPurpose::DomainPhase
        {
            return Err(RuleError::WrongScope);
        }
        if !secret.verify_commitment(&source.context, source.commitment) {
            return Err(protocol_crypto::CryptoError::SecretCommitmentMismatch.into());
        }
        Ok(())
    }
}
