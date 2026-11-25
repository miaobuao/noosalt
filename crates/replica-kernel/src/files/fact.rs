use std::{fmt, sync::Arc};

use protocol_crypto::{
    AeadOpenedPlaintext, DeviceSigner, EntropySource, PhaseSecret, open_fact_metadata,
    open_signed_fact_metadata, seal_fact_metadata, sign_fact_envelope, verify_fact_envelope,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, FactId, ProtocolProfileId, ResourceId,
    ResourceKind, ResourceWritePolicy,
};
use zeroize::Zeroizing;

use protocol_types::envelope::SecretPurpose;
use protocol_types::fact::FactContextV1;
pub use protocol_types::fact::SignedFactEnvelopeV1 as SignedResourceFact;

use crate::keys::PhaseSecretBinding;
use crate::{DeviceRef, RuleError};

use super::{DirectoryChange, FileContentRef, LogFact};

#[cfg(test)]
#[path = "fact/test_support.rs"]
pub(super) mod test_support;

/// Private file-root metadata. Its descriptor includes a DEK and must be encrypted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVersion {
    pub content: FileContentRef,
    /// Audit reference only; never a substitute for a legal causal dependency.
    pub adopted_from: Option<FactId>,
    /// Cryptographic write policy locked immutably at genesis (`Some` iff genesis).
    pub write_policy: Option<ResourceWritePolicy>,
}

impl FileVersion {
    pub fn genesis(content: FileContentRef, write_policy: ResourceWritePolicy) -> Self {
        Self {
            content,
            adopted_from: None,
            write_policy: Some(write_policy),
        }
    }

    pub fn next(content: FileContentRef, adopted_from: Option<FactId>) -> Self {
        Self {
            content,
            adopted_from,
            write_policy: None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResourceMetadata {
    File(FileVersion),
    Directory(DirectoryChange),
    AppendLog(LogFact),
}

impl ResourceMetadata {
    pub fn kind(&self) -> ResourceKind {
        match self {
            Self::File(_) => ResourceKind::File,
            Self::Directory(_) => ResourceKind::Directory,
            Self::AppendLog(_) => ResourceKind::AppendLog,
        }
    }
}

impl WireValue for ResourceMetadata {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::File(file) => {
                encoder.array(4);
                self.kind().encode(encoder);
                file.content.encode(encoder);
                match file.adopted_from {
                    Some(id) => id.encode(encoder),
                    None => encoder.null(),
                }
                match file.write_policy {
                    Some(policy) => policy.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::Directory(change) => {
                encoder.array(2);
                self.kind().encode(encoder);
                change.encode(encoder);
            }
            Self::AppendLog(log_fact) => {
                encoder.array(2);
                self.kind().encode(encoder);
                log_fact.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        match (fields, ResourceKind::decode(decoder)?) {
            (4, ResourceKind::File) => Ok(Self::File(FileVersion {
                content: FileContentRef::decode(decoder)?,
                adopted_from: decoder.optional()?,
                write_policy: decoder.optional()?,
            })),
            (2, ResourceKind::Directory) => Ok(Self::Directory(DirectoryChange::decode(decoder)?)),
            (2, ResourceKind::AppendLog) => Ok(Self::AppendLog(LogFact::decode(decoder)?)),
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
    pub write_grant: Option<Box<crate::grants::SignedGrantV1>>,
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

    pub fn genesis_write_policy(&self) -> Option<ResourceWritePolicy> {
        match &self.metadata {
            ResourceMetadata::File(file) => file.write_policy,
            ResourceMetadata::Directory(
                DirectoryChange::Initialize { write_policy }
                | DirectoryChange::InitializeSpace { write_policy, .. },
            )
            | ResourceMetadata::AppendLog(LogFact::Initialize { write_policy }) => {
                Some(*write_policy)
            }
            ResourceMetadata::Directory(_) | ResourceMetadata::AppendLog(_) => None,
        }
    }
}

impl WireValue for ResourceFact {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(if self.write_grant.is_some() { 9 } else { 8 });
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.resource.encode(encoder);
        self.profile.encode(encoder);
        self.author.encode(encoder);
        self.policy.encode(encoder);
        self.parents.encode(encoder);
        self.metadata.encode(encoder);
        if let Some(grant) = &self.write_grant {
            grant.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        if len != 8 && len != 9 {
            return Err(DecodeError::UnsupportedProfile);
        }
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            resource: ResourceId::decode(decoder)?,
            profile: ProtocolProfileId::decode(decoder)?,
            author: DeviceRef::decode(decoder)?,
            policy: DomainControlId::decode(decoder)?,
            parents: CanonicalSet::decode(decoder)?,
            metadata: ResourceMetadata::decode(decoder)?,
            write_grant: if len == 9 {
                Some(Box::new(crate::grants::SignedGrantV1::decode(decoder)?))
            } else {
                None
            },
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
    pub fn original_arc(&self) -> Arc<SignedResourceFact> {
        Arc::clone(&self.original)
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
        let mut plaintext = Encoder::default();
        body.metadata.encode(&mut plaintext);
        if let Some(grant) = &body.write_grant {
            grant.encode(&mut plaintext);
        }
        let plaintext = Zeroizing::new(plaintext.into_bytes());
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
        Self::open_arc(Arc::new(original), source, secret)
    }

    pub fn open_arc(
        original: Arc<SignedResourceFact>,
        source: &PhaseSecretBinding,
        secret: &PhaseSecret,
    ) -> Result<Self, RuleError> {
        let context = &original.encrypted.header.context;
        Self::check_material(context, source, secret)?;
        let plaintext = open_signed_fact_metadata(secret, &original)?;
        Self::decode_opened_fact(original, source, plaintext)
    }

    /// Reopen a resource fact loaded from an AEAD-authenticated (`K_store`)
    /// local snapshot without redundantly re-verifying its Ed25519 signature.
    /// MUST NEVER be called on uncompacted journal entries or network inputs.
    pub fn open_from_authenticated_snapshot_arc(
        original: Arc<SignedResourceFact>,
        source: &PhaseSecretBinding,
        secret: &PhaseSecret,
    ) -> Result<Self, RuleError> {
        let context = &original.encrypted.header.context;
        Self::check_material(context, source, secret)?;
        let plaintext = open_fact_metadata(secret, &original.encrypted)?;
        Self::decode_opened_fact(original, source, plaintext)
    }

    /// Reopen a resource fact loaded from an AEAD-authenticated local snapshot
    /// when the caller has already verified `secret.verify_commitment(&source.context, source.commitment)`.
    /// Scope binding checks (`domain`, `profile`, `purpose`) are still enforced.
    pub fn open_from_authenticated_snapshot_arc_verified(
        original: Arc<SignedResourceFact>,
        source: &PhaseSecretBinding,
        secret: &PhaseSecret,
    ) -> Result<Self, RuleError> {
        let context = &original.encrypted.header.context;
        Self::check_scope(context, source)?;
        let plaintext = open_fact_metadata(secret, &original.encrypted)?;
        Self::decode_opened_fact(original, source, plaintext)
    }

    fn decode_opened_fact(
        original: Arc<SignedResourceFact>,
        source: &PhaseSecretBinding,
        plaintext: AeadOpenedPlaintext,
    ) -> Result<Self, RuleError> {
        let context = &original.encrypted.header.context;
        let mut decoder = Decoder::new(plaintext.as_bytes());
        let metadata = ResourceMetadata::decode(&mut decoder)
            .map_err(|_| RuleError::InvalidResourceMetadata)?;
        let write_grant = if decoder.remaining_len() > 0 {
            Some(Box::new(
                crate::grants::SignedGrantV1::decode(&mut decoder)
                    .map_err(|_| RuleError::InvalidResourceMetadata)?,
            ))
        } else {
            None
        };
        decoder
            .finish()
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
            write_grant,
        };
        Ok(Self {
            id: original.id(),
            body,
            source: source.clone(),
            original,
        })
    }

    fn check_scope(context: &FactContextV1, source: &PhaseSecretBinding) -> Result<(), RuleError> {
        if source.context.domain != context.domain
            || source.context.profile != context.profile
            || source.context.purpose != SecretPurpose::DomainPhase
        {
            return Err(RuleError::WrongScope);
        }
        Ok(())
    }

    fn check_material(
        context: &FactContextV1,
        source: &PhaseSecretBinding,
        secret: &PhaseSecret,
    ) -> Result<(), RuleError> {
        Self::check_scope(context, source)?;
        if !secret.verify_commitment(&source.context, source.commitment) {
            return Err(protocol_crypto::CryptoError::SecretCommitmentMismatch.into());
        }
        Ok(())
    }
}
